const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const { Database } = require('./lib/database');
const { VAPTScanner, validateTargetUrl } = require('./lib/scanner');
const { ReportGenerator } = require('./lib/reportGenerator');

function runPythonScanner(targetUrl, scanType, wordlist, onLog) {
  return new Promise((resolve, reject) => {
    const scriptPath = path.join(process.cwd(), 'modules', 'scanner.py');
    if (!fs.existsSync(scriptPath)) {
      return reject(Object.assign(new Error('Python scanner module not found'), { code: 'ENOENT' }));
    }

    const args = [scriptPath, '--target', targetUrl, '--scan-type', scanType];
    if (wordlist) {
      args.push('--wordlist', wordlist);
    }

    const pythonBin = process.env.PYTHON_BIN || (process.platform === 'win32' ? 'python' : 'python3');
    const child = spawn(pythonBin, args, {
      cwd: process.cwd(),
      env: process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdoutBuf = '';
    let stderrBuf = '';
    let finalResults = null;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGTERM');
        reject(new Error('Python scanner timed out after 120 seconds.'));
      }
    }, 120000);

    const handleLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const msg = JSON.parse(trimmed);
        if (msg.event === 'log' && onLog) {
          onLog(msg.message, msg.phase || 'init');
        } else if (msg.event === 'result') {
          finalResults = msg.results;
        } else if (msg.event === 'error') {
          stderrBuf += (stderrBuf ? '\n' : '') + String(msg.message || 'Python scanner error');
        }
      } catch {
        // Ignore non-JSON diagnostic lines
      }
    };

    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      let nlIdx;
      while ((nlIdx = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, nlIdx);
        stdoutBuf = stdoutBuf.slice(nlIdx + 1);
        handleLine(line);
      }
    });

    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (stdoutBuf.trim()) handleLine(stdoutBuf);
      if (settled) return;
      settled = true;
      if (code === 0 && finalResults) {
        resolve(finalResults);
      } else {
        reject(new Error(stderrBuf.trim().slice(0, 300) || `Python scanner exited with code ${code}`));
      }
    });
  });
}

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(process.cwd(), 'views'));

const db = new Database();
db.initDb();

// Precomputed dummy hash for constant-time login response on unknown usernames
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 10);

const scanSessions = new Map();
const reportsDir = path.resolve(process.cwd(), 'static', 'reports');
fs.mkdirSync(reportsDir, { recursive: true });

// ─── Security Headers ──────────────────────────────────────────────────────────

app.use((req, res, next) => {
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'"
  );
  if (isHttps) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// ─── Body Parsers & Static Assets ──────────────────────────────────────────────

app.use(express.urlencoded({ extended: true, limit: '64kb' }));
app.use(express.json({ limit: '64kb' }));
// Block direct unauthenticated access to generated reports; serve only via /report/:scanId/:ext
app.use('/static/reports', (_req, res) => res.status(404).end());
app.use(
  '/static',
  express.static(path.join(process.cwd(), 'static'), {
    dotfiles: 'deny',
    index: false,
    maxAge: '1h',
  })
);

// ─── Sessions & Partitioned Cookie Handling ────────────────────────────────────

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

app.use(
  session({
    name: 'vapt.sid',
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    proxy: true,
    rolling: true,
    cookie: {
      httpOnly: true,
      maxAge: 2 * 60 * 60 * 1000, // 2-hour idle timeout
    },
  })
);

function isHttpsRequest(req) {
  const proto = String(req.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase();
  if (req.secure || proto === 'https') return true;
  const origin = String(req.get('origin') || req.get('referer') || '');
  return origin.startsWith('https://');
}

function applySessionCookiePolicy(req) {
  if (!req.session || !req.session.cookie) return;
  const isHttps = isHttpsRequest(req);
  req.session.cookie.httpOnly = true;
  req.session.cookie.secure = isHttps;
  req.session.cookie.sameSite = isHttps ? 'none' : 'lax';
  req.session.cookie.maxAge = 2 * 60 * 60 * 1000;
}

function redirectWithFlash(req, res, targetPath, category, message) {
  req.flash(category, message);
  if (req.session && typeof req.session.save === 'function') {
    return req.session.save(() => res.redirect(targetPath));
  }
  return res.redirect(targetPath);
}

// Ensure iframe-compatible cookie attributes on HTTPS while staying usable on local HTTP
app.use((req, res, next) => {
  const isHttps = isHttpsRequest(req);
  applySessionCookiePolicy(req);
  if (isHttps) {
    const origSetHeader = res.setHeader.bind(res);
    res.setHeader = function patchedSetHeader(name, value) {
      if (String(name).toLowerCase() === 'set-cookie') {
        const list = Array.isArray(value) ? value : [value];
        const updated = list.map((cookie) => {
          const str = String(cookie);
          if (str.startsWith('vapt.sid=')) {
            let patched = str;
            if (!/;\s*HttpOnly/i.test(patched)) patched += '; HttpOnly';
            if (!/;\s*Secure/i.test(patched)) patched += '; Secure';
            if (!/;\s*SameSite=/i.test(patched)) patched += '; SameSite=None';
            if (!/;\s*Partitioned/i.test(patched)) patched += '; Partitioned';
            return patched;
          }
          return str;
        });
        return origSetHeader(name, updated);
      }
      return origSetHeader(name, value);
    };
  }
  next();
});

// ─── Flash Messages & CSRF Token Setup ─────────────────────────────────────────

app.use((req, res, next) => {
  if (req.session && !req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  req.flash = (category, message) => {
    if (!req.session.flashes) req.session.flashes = [];
    req.session.flashes.push({ category, message });
  };
  const messages = (req.session && req.session.flashes) || [];
  if (req.session) req.session.flashes = [];
  res.locals.messages = messages;
  res.locals.session = req.session || {};
  res.locals.csrfToken = (req.session && req.session.csrfToken) || '';
  res.locals.activePage = '';
  next();
});

function timingSafeMatch(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyOriginAndCsrf(req, res, next) {
  const forwardedHost = String(req.get('x-forwarded-host') || '').split(',')[0].trim().toLowerCase();
  const hostHeader = String(req.get('host') || '').split(',')[0].trim().toLowerCase();
  const origin = req.get('origin');
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const allowedHosts = new Set([forwardedHost, hostHeader].filter(Boolean));
      const isLocalProxyHost = /^(127\.0\.0\.1|localhost)(:\d+)?$/.test(hostHeader);
      const isPreviewHost = originHost.endsWith('.run.app');
      if (!allowedHosts.has(originHost) && !(isLocalProxyHost && isPreviewHost && !forwardedHost)) {
        if (req.xhr || req.is('application/json')) {
          return res.status(403).json({ error: 'Cross-origin request blocked.' });
        }
        return res.status(403).send('Forbidden: cross-origin request rejected.');
      }
    } catch {
      return res.status(403).send('Forbidden: invalid origin.');
    }
  }

  const sessionToken = req.session && req.session.csrfToken;
  const submittedToken = req.get('x-csrf-token') || (req.body && req.body._csrf);
  if (!timingSafeMatch(sessionToken, submittedToken)) {
    if (req.xhr || req.is('application/json')) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token. Please refresh the page.' });
    }
    const back = req.path === '/register' ? '/register' : req.path === '/forgot-password' ? '/forgot-password' : '/login';
    return redirectWithFlash(req, res, back, 'error', 'Security token expired. Please try again.');
  }
  next();
}

// ─── Sliding-Window Rate Limiter ───────────────────────────────────────────────

function createRateLimiter({ windowMs, max, message, json = false }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [key, times] of hits.entries()) {
      const fresh = times.filter((t) => now - t < windowMs);
      if (fresh.length === 0) hits.delete(key);
      else hits.set(key, fresh);
    }
  }, Math.min(windowMs, 60 * 1000)).unref();

  return (req, res, next) => {
    const ip = String(req.ip || req.socket.remoteAddress || 'unknown');
    const now = Date.now();
    const recent = (hits.get(ip) || []).filter((t) => now - t < windowMs);
    if (recent.length >= max) {
      if (json) return res.status(429).json({ error: message });
      req.flash('error', message);
      return res.status(429).redirect(req.path === '/register' ? '/register' : '/login');
    }
    recent.push(now);
    hits.set(ip, recent);
    next();
  };
}

const authLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 25,
  message: 'Too many authentication attempts. Please wait 15 minutes and try again.',
});

const scanLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  max: 15,
  message: 'Scan rate limit reached. Please wait a few minutes before launching another scan.',
  json: true,
});

// ─── Helpers & Auth Guards ─────────────────────────────────────────────────────

function requireAuthPage(req, res, next) {
  if (!req.session || !req.session.user_id) return res.redirect('/login');
  next();
}

function requireAuthApi(req, res, next) {
  if (!req.session || !req.session.user_id) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

function isValidScanId(id) {
  return /^[a-f0-9-]{8,64}$/i.test(String(id || ''));
}

function isStrongPassword(password) {
  return (
    password.length >= 10 &&
    /[A-Z]/.test(password) &&
    /[a-z]/.test(password) &&
    /[0-9]/.test(password) &&
    /[^A-Za-z0-9]/.test(password)
  );
}

// ─── Auth Routes ───────────────────────────────────────────────────────────────

app.get('/favicon.ico', (_req, res) => {
  res.status(204).end();
});

app.get('/', (req, res) => {
  if (!req.session.user_id) return res.render('login');
  return res.redirect('/dashboard');
});

app.get('/login', (req, res) => {
  if (req.session.user_id) return res.redirect('/dashboard');
  res.render('login');
});

app.post('/login', authLimiter, verifyOriginAndCsrf, async (req, res) => {
  const identifier = String(req.body.username || '').trim();
  const password = String(req.body.password || '');

  if (!identifier || !password || identifier.length > 120 || password.length > 256) {
    return redirectWithFlash(req, res, '/login', 'error', 'Invalid credentials. Please try again.');
  }

  if (!db.hasAnyUser()) {
    return redirectWithFlash(
      req,
      res,
      '/login',
      'info',
      'No account exists yet after server startup. Click Create Account below to register your admin login.'
    );
  }

  if (db.isLockedOut(identifier)) {
    return redirectWithFlash(req, res, '/login', 'error', 'Account temporarily locked due to repeated failed attempts. Try again later.');
  }

  const user = db.getUserByUsername(identifier) || db.getUserByEmail(identifier);
  const hashToCheck = user ? user.password : DUMMY_PASSWORD_HASH;
  const passwordOk = await bcrypt.compare(password, hashToCheck);

  if (!user || !passwordOk) {
    db.recordLoginFailure(identifier);
    return redirectWithFlash(req, res, '/login', 'error', 'Invalid credentials. Please try again.');
  }

  db.clearLoginFailures(identifier);

  // Regenerate session ID to prevent session fixation while preserving HTTPS iframe cookie flags
  req.session.regenerate((err) => {
    if (err) {
      return redirectWithFlash(req, res, '/login', 'error', 'Could not create session. Please try again.');
    }
    applySessionCookiePolicy(req);
    req.session.user_id = user.id;
    req.session.username = user.username;
    req.session.role = user.role;
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.save(() => res.redirect('/dashboard'));
  });
});

app.get('/register', (req, res) => {
  if (req.session.user_id) return res.redirect('/dashboard');
  res.render('register');
});

app.post('/register', authLimiter, verifyOriginAndCsrf, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const confirm = String(req.body.confirm_password || '');

  if (!username || !email || !password) {
    return redirectWithFlash(req, res, '/register', 'error', 'All fields are required.');
  }
  if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
    return redirectWithFlash(req, res, '/register', 'error', 'Username must be 3–32 characters (letters, numbers, ., _, -).');
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) {
    return redirectWithFlash(req, res, '/register', 'error', 'Please enter a valid email address.');
  }
  if (password !== confirm) {
    return redirectWithFlash(req, res, '/register', 'error', 'Passwords do not match.');
  }
  if (!isStrongPassword(password)) {
    return redirectWithFlash(req, res, '/register', 'error', 'Password must be at least 10 characters with uppercase, lowercase, number, and symbol.');
  }
  if (db.getUserByUsername(username) || db.getUserByEmail(email)) {
    return redirectWithFlash(req, res, '/register', 'error', 'An account with that username or email already exists.');
  }

  const hashed = await bcrypt.hash(password, 10);
  db.createUser(username, email, hashed);
  return redirectWithFlash(req, res, '/login', 'success', 'Registration successful. Please sign in.');
});

app.get('/forgot-password', (req, res) => {
  res.render('forgot_password');
});

app.post('/forgot-password', authLimiter, verifyOriginAndCsrf, (_req, res) => {
  _req.flash('info', 'If that email is registered, password reset instructions have been prepared.');
  return res.redirect('/forgot-password');
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('vapt.sid', { path: '/' });
    res.redirect('/login');
  });
});

// ─── Dashboard ─────────────────────────────────────────────────────────────────

app.get('/dashboard', requireAuthPage, (req, res) => {
  const scans = db.getScansByUser(req.session.user_id);
  const stats = {
    total: scans.length,
    completed: scans.filter((s) => s.status === 'completed').length,
    running: scans.filter((s) => s.status === 'running').length,
    critical: scans.filter((s) => (s.critical_count || 0) > 0).length,
  };
  res.render('dashboard', { scans: scans.slice(0, 5), stats });
});

// ─── Scanner ───────────────────────────────────────────────────────────────────

app.get('/scan', requireAuthPage, (req, res) => {
  res.render('scan');
});

app.post('/scan/start', requireAuthApi, scanLimiter, verifyOriginAndCsrf, async (req, res) => {
  const rawTarget = String((req.body && req.body.target) || '').trim();
  const scanType = String((req.body && req.body.scan_type) || 'full').trim();
  const wordlist = String((req.body && req.body.wordlist) || '').slice(0, 4096);

  if (!['full', 'recon', 'vuln', 'quick'].includes(scanType)) {
    return res.status(400).json({ error: 'Invalid scan type.' });
  }

  if (db.countRunningScansByUser(req.session.user_id) >= 2) {
    return res.status(429).json({ error: 'You already have 2 active scans running. Please wait for them to finish.' });
  }

  let validatedTarget;
  try {
    validatedTarget = await validateTargetUrl(rawTarget);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  const scanId = crypto.randomUUID();
  const userId = req.session.user_id;
  db.createScan(scanId, userId, validatedTarget.normalizedTarget, scanType);

  const sessionData = {
    status: 'running',
    progress: [],
    results: {},
    target: validatedTarget.normalizedTarget,
    userId,
  };
  scanSessions.set(scanId, sessionData);

  (async () => {
    const scanner = new VAPTScanner(validatedTarget, scanType, wordlist);
    const log = (message, phase = 'init') => {
      const time = new Date().toTimeString().slice(0, 8);
      sessionData.progress.push({ message: String(message).slice(0, 240), phase, time });
    };

    try {
      let results;
      try {
        results = await runPythonScanner(validatedTarget.normalizedTarget, scanType, wordlist, log);
      } catch (pyErr) {
        if (pyErr && pyErr.code === 'ENOENT') {
          log('Python 3 unavailable; falling back to Node.js assessment engine...', 'init');
          results = null;
        } else {
          throw pyErr;
        }
      }

      if (!results) {
        log('Initializing Security Assessment Engine...', 'init');
        log(`Target: ${validatedTarget.normalizedTarget}`, 'init');

        results = {};

        // Phase 1: Reconnaissance
        log('PHASE 1: Reconnaissance Started', 'recon');
      log('Running web technology detection...', 'recon');
      results.tech = await scanner.detectTechnologies();
      log('Technology detection complete.', 'recon');

      log('Running web crawler/spider...', 'recon');
      results.crawl = await scanner.crawl();
      log(`Crawler found ${(results.crawl.links || []).length} links and ${(results.crawl.forms || []).length} forms.`, 'recon');

      log('Running subdomain discovery...', 'recon');
      results.subdomains = await scanner.discoverSubdomains();
      log(`Found ${(results.subdomains.found || []).length} subdomains.`, 'recon');

      log('Running path discovery...', 'recon');
      results.dirs = await scanner.fuzzDirectories(wordlist);
      log(`Path discovery complete. ${(results.dirs.found || []).length} paths found.`, 'recon');

      // Phase 2: Enumeration
      if (scanType !== 'recon') {
        log('PHASE 2: Enumeration Started', 'enum');
        log('Checking common service ports...', 'enum');
        results.ports = await scanner.scanPorts();
        log(`Port check complete. ${(results.ports.open || []).length} open ports found.`, 'enum');

        log('Running service enumeration & banner inspection...', 'enum');
        results.services = await scanner.enumerateServices(results.ports.open || []);
        log('Service enumeration complete.', 'enum');

        log('Running OS hinting...', 'enum');
        results.os = await scanner.detectOS();
        log('OS detection complete.', 'enum');
      } else {
        results.ports = { host: scanner.hostname, ip: scanner.hostname, open: [], closed: [], total_scanned: 0 };
        results.services = {};
        results.os = { os: 'Skipped (Recon only)', confidence: 'N/A', hints: [] };
      }

      // Phase 3: Defensive Audits
      if (scanType !== 'recon') {
        log('PHASE 3: Security Audit Started', 'vuln');
        log('Checking output encoding (baseline XSS reflection audit)...', 'vuln');
        results.xss = await scanner.testXss();
        log(`Output encoding check complete. ${(results.xss.findings || []).length} findings.`, 'vuln');

        log('Checking verbose database error leakage...', 'vuln');
        results.sqli = await scanner.testSqli();
        log(`Database error check complete. ${(results.sqli.findings || []).length} findings.`, 'vuln');

        log('Reviewing file/path parameters...', 'vuln');
        results.lfi = await scanner.testLfi();
        log(`Path parameter review complete. ${(results.lfi.findings || []).length} findings.`, 'vuln');

        log('Reviewing object reference parameters...', 'vuln');
        results.idor = await scanner.testIdor();
        log(`Object reference review complete. ${(results.idor.findings || []).length} findings.`, 'vuln');

        log('Checking POST forms for anti-CSRF tokens...', 'vuln');
        results.csrf = await scanner.checkCsrf();
        log(`CSRF audit complete. ${(results.csrf.findings || []).length} findings.`, 'vuln');

        log('Checking redirect parameter handling...', 'vuln');
        results.open_redirect = await scanner.checkOpenRedirect();
        log(`Redirect audit complete. ${(results.open_redirect.findings || []).length} findings.`, 'vuln');

        log('Running deep security header, CSP, CORS & cookie audit...', 'vuln');
        results.headers = await scanner.checkHeaders();
        log(`Header & cookie audit complete. ${(results.headers.findings || []).length} findings.`, 'vuln');

        log('Inspecting TLS/SSL certificate & protocol...', 'vuln');
        results.ssl = await scanner.checkSsl();
        log('TLS/SSL audit complete.', 'vuln');

        log('Auditing client-side exposure (SRI, mixed content, libraries, secrets, stack traces)...', 'vuln');
        results.exposure = await scanner.checkClientExposure();
        log(`Client-side exposure audit complete. ${(results.exposure.findings || []).length} findings.`, 'vuln');

        log('Checking DNS & email security records (SPF, DMARC, CAA)...', 'vuln');
        results.dns = await scanner.checkDnsSecurity();
        log(`DNS security check complete. ${(results.dns.findings || []).length} findings.`, 'vuln');

        log('Discovering API endpoints...', 'vuln');
        results.api = await scanner.discoverApiEndpoints();
        log(`API discovery complete. ${(results.api.found || []).length} endpoints found.`, 'vuln');

        log('Mapping findings to OWASP Top 10 (2025)...', 'vuln');
        results.owasp = await scanner.checkOwasp(results);
        log('OWASP Top 10 (2025) mapping complete.', 'vuln');
      } else {
        results.xss = { findings: [] };
        results.sqli = { findings: [] };
        results.lfi = { findings: [], targets_tested: 0, total_found: 0 };
        results.idor = { findings: [] };
        results.csrf = { findings: [], forms_checked: 0 };
        results.open_redirect = { findings: [] };
        results.headers = { findings: [] };
        results.ssl = { info: {}, findings: [] };
        results.exposure = { findings: [], checked: 0 };
        results.dns = { info: {}, findings: [], skipped: true };
        results.api = { found: [], checked: 0 };
        results.owasp = { findings: [] };
      }

        // Phase 4: Analysis
        log('PHASE 4: Vulnerability Analysis Started', 'analysis');
        results.analysis = scanner.analyzeVulnerabilities(results);
        log('Severity classification & CVSS scoring complete.', 'analysis');
        log('Remediation priorities generated.', 'analysis');
      }

      // Generate Reports
      log('Generating PDF & JSON Reports...', 'report');
      const reportGen = new ReportGenerator(validatedTarget.normalizedTarget, results, scanId);
      const jsonPath = reportGen.generateJson();
      const pdfPath = await reportGen.generatePdf();
      results.reports = { pdf: pdfPath, json: jsonPath };
      log('Reports generated successfully.', 'report');

      log('Scan Completed Successfully!', 'complete');
      sessionData.status = 'completed';
      sessionData.results = results;

      const vulnCounts = (results.analysis && results.analysis.severity_counts) || {};
      db.updateScan(
        scanId,
        'completed',
        JSON.stringify(results),
        vulnCounts.Critical || 0,
        vulnCounts.High || 0,
        vulnCounts.Medium || 0,
        vulnCounts.Low || 0
      );
    } catch (err) {
      log(`Scan stopped: ${err.message}`, 'complete');
      sessionData.status = 'completed';
      db.updateScan(scanId, 'completed', JSON.stringify(sessionData.results || {}), 0, 0, 0, 0);
    }
  })();

  return res.json({ scan_id: scanId });
});

function deriveOverallRisk(counts = {}) {
  if ((Number(counts.Critical) || 0) > 0) return 'Critical';
  if ((Number(counts.High) || 0) > 0) return 'High';
  if ((Number(counts.Medium) || 0) > 0) return 'Medium';
  return 'Low';
}

function normalizeAnalysisRisk(results) {
  if (!results || typeof results !== 'object') return results;
  if (results.analysis && typeof results.analysis === 'object') {
    const counts = results.analysis.severity_counts || {};
    if (results.analysis.severity_counts) {
      results.analysis.overall_risk = deriveOverallRisk(counts);
    }
  }
  return results;
}

app.get('/scan/:scanId/status', requireAuthApi, (req, res) => {
  const { scanId } = req.params;
  if (!isValidScanId(scanId)) return res.status(400).json({ error: 'Invalid scan ID' });

  if (!scanSessions.has(scanId)) {
    const scan = db.getScan(scanId);
    if (scan && scan.user_id === req.session.user_id && scan.results) {
      return res.json({ status: 'completed', progress: [], results: normalizeAnalysisRisk(JSON.parse(scan.results)) });
    }
    return res.status(404).json({ error: 'Scan not found' });
  }

  const data = scanSessions.get(scanId);
  if (data.userId !== req.session.user_id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  return res.json({ status: data.status, progress: data.progress, results: normalizeAnalysisRisk(data.results || {}) });
});

app.get('/scan/:scanId/results', requireAuthPage, (req, res) => {
  const { scanId } = req.params;
  if (!isValidScanId(scanId)) {
    req.flash('error', 'Invalid scan ID.');
    return res.redirect('/history');
  }
  const scan = db.getScan(scanId);
  if (!scan || scan.user_id !== req.session.user_id) {
    req.flash('error', 'Scan not found.');
    return res.redirect('/history');
  }
  const results = scan.results ? normalizeAnalysisRisk(JSON.parse(scan.results)) : {};
  return res.render('results', { scan, results });
});

// ─── Reports (Strict Ownership + Path Confinement) ────────────────────────────

async function sendAuthorizedReport(req, res, ext) {
  const { scanId } = req.params;
  if (!isValidScanId(scanId)) return res.status(400).json({ error: 'Invalid scan ID' });

  const scan = db.getScan(scanId);
  if (!scan || scan.user_id !== req.session.user_id) {
    return res.status(404).json({ error: 'Report not found' });
  }

  const safeFile = path.resolve(reportsDir, `${path.basename(scanId)}.${ext}`);
  if (!safeFile.startsWith(reportsDir + path.sep)) {
    return res.status(404).json({ error: 'Report not found' });
  }

  // Always regenerate PDFs on download so stale/legacy files are never served;
  // also regenerate JSON if missing from disk.
  if (ext === 'pdf' || (ext === 'json' && !fs.existsSync(safeFile))) {
    try {
      const parsedResults = scan.results ? normalizeAnalysisRisk(JSON.parse(scan.results)) : {};
      const reportGen = new ReportGenerator(scan.target, parsedResults, scanId);
      if (scan.created_at) reportGen.timestamp = scan.created_at;
      if (ext === 'pdf') {
        await reportGen.generatePdf();
      } else {
        reportGen.generateJson();
      }
    } catch (err) {
      console.error(`Live ${ext.toUpperCase()} generation error:`, err.message);
      return res.status(500).json({ error: `Could not generate ${ext.toUpperCase()} report` });
    }
  }

  if (!fs.existsSync(safeFile)) {
    return res.status(404).json({ error: 'Report not found' });
  }

  let fileBuffer;
  try {
    fileBuffer = fs.readFileSync(safeFile);
  } catch (err) {
    console.error(`Report read error (${ext}):`, err.message);
    return res.status(500).json({ error: 'Could not read report file' });
  }

  const filename = `VAPT_Report_${scanId.slice(0, 8)}.${ext}`;
  const isInline = req.query.inline === '1' && ext === 'pdf';
  const contentType = ext === 'pdf' ? 'application/pdf' : 'application/json; charset=utf-8';
  const disposition = isInline ? 'inline' : 'attachment';

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', contentType);
  res.setHeader(
    'Content-Disposition',
    `${disposition}; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(filename)}`
  );
  res.setHeader('Content-Length', String(fileBuffer.length));
  res.setHeader('Accept-Ranges', 'none');
  // Use private revalidation instead of no-store/Pragma so Android & iOS download managers succeed
  res.setHeader('Cache-Control', 'private, max-age=0, must-revalidate');
  return res.status(200).end(fileBuffer);
}

app.get('/report/:scanId/pdf', requireAuthPage, (req, res) => sendAuthorizedReport(req, res, 'pdf'));
app.get('/report/:scanId/json', requireAuthPage, (req, res) => sendAuthorizedReport(req, res, 'json'));

// ─── History ───────────────────────────────────────────────────────────────────

app.get('/history', requireAuthPage, (req, res) => {
  const scans = db.getScansByUser(req.session.user_id);
  res.render('history', { scans });
});

app.post('/scan/:scanId/delete', requireAuthApi, verifyOriginAndCsrf, (req, res) => {
  const { scanId } = req.params;
  if (!isValidScanId(scanId)) return res.status(400).json({ error: 'Invalid scan ID' });
  const deleted = db.deleteScan(scanId, req.session.user_id);
  if (!deleted) return res.status(404).json({ error: 'Scan not found' });
  scanSessions.delete(scanId);
  return res.json({ success: true });
});

// ─── Help & Health ─────────────────────────────────────────────────────────────

app.get('/help', requireAuthPage, (req, res) => {
  res.render('help');
});

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

// ─── Safe Error Handler (No Stack Traces Leaked) ───────────────────────────────

app.use((err, _req, res, _next) => {
  console.error('[Server Error]', err.message);
  if (res.headersSent) return;
  res.status(500).send('An unexpected error occurred.');
});

// ─── Start Server ──────────────────────────────────────────────────────────────

app.listen(PORT, HOST, () => {
  console.log(`VAPT Scanner running at http://${HOST}:${PORT}`);
});
