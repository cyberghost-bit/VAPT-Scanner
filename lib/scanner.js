/**
 * Advanced VAPT Scanner Engine (Enterprise Defensive Assessment Edition)
 * Features:
 * - Strict SSRF protection (scheme allowlist + DNS validation + private/metadata IP blocking)
 * - Soft-404 / SPA catch-all baseline fingerprinting (eliminates false positives on HTTP 200 fallbacks)
 * - Safe redirect tracing + Brotli/Gzip/Deflate decoding + 256 KB inspection window
 * - Directive-level CSP, HSTS, COOP/CORP/COEP, Cache-Control, CORS (arbitrary/null/subdomain), HTTP method audits
 * - Per-cookie security audit (session awareness, __Host-/__Secure- prefix rules, SameSite=None validation)
 * - Deep TLS/SSL inspection (protocol, cipher strength, key bits, SAN match, expiry windows)
 * - DNS & email security checks (SPF, DMARC, CAA, MX)
 * - Client-side exposure audit (SRI, mixed content, masked secrets, outdated JS libs, source maps, stack traces)
 * - Context-aware baseline-compared reflection & DB error checks (zero false positives on baseline text)
 * - CWE, Confidence, CVSS v3.1, and dynamic OWASP Top 10 (2025) mapping
 */

const http = require('http');
const https = require('https');
const dns = require('dns').promises;
const net = require('net');
const tls = require('tls');
const zlib = require('zlib');
const crypto = require('crypto');
const { URL } = require('url');

function isPrivateOrReservedIp(ip) {
  const clean = String(ip || '').trim().toLowerCase();
  if (!clean) return true;

  const mappedMatch = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  const ipv4Candidate = mappedMatch ? mappedMatch[1] : clean;

  if (net.isIPv4(ipv4Candidate)) {
    const parts = ipv4Candidate.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // Link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === '::1' || clean === '::') return true;
    if (clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('ff')) {
      return true;
    }
    return false;
  }

  return true;
}

async function validateTargetUrl(rawTarget) {
  let target = String(rawTarget || '').trim();
  if (!target) throw new Error('Target is required.');
  if (!target.includes('://')) {
    target = `https://${target}`;
  }

  let parsed;
  try {
    parsed = new URL(target);
  } catch {
    throw new Error('Invalid target URL format.');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only http:// and https:// targets are permitted.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    throw new Error('Target hostname is missing.');
  }

  const allowPrivate = String(process.env.ALLOW_PRIVATE_TARGETS || 'false').toLowerCase() === 'true';
  if (!allowPrivate) {
    if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) {
      throw new Error('Scanning loopback or local hostnames is disabled by security policy.');
    }

    if (net.isIP(hostname)) {
      if (isPrivateOrReservedIp(hostname)) {
        throw new Error('Scanning private, loopback, or metadata IP addresses is blocked by security policy.');
      }
    } else {
      let records = [];
      try {
        records = await dns.lookup(hostname, { all: true, verbatim: true });
      } catch {
        throw new Error(`Could not resolve hostname: ${hostname}`);
      }
      if (!records.length) {
        throw new Error(`Hostname resolved to no addresses: ${hostname}`);
      }
      for (const rec of records) {
        if (isPrivateOrReservedIp(rec.address)) {
          throw new Error('Target resolves to a private, loopback, or metadata IP address (blocked by policy).');
        }
      }
    }
  }

  return {
    normalizedTarget: `${parsed.protocol}//${parsed.host}${parsed.pathname === '/' ? '' : parsed.pathname}`,
    parsed,
    hostname,
    baseUrl: `${parsed.protocol}//${parsed.host}`,
  };
}

function compareSemver(a, b) {
  const pa = String(a || '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i += 1) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

function maskSecret(val) {
  const s = String(val || '');
  if (s.length <= 8) return '****';
  return `${s.slice(0, 4)}${'*'.repeat(Math.min(12, s.length - 8))}${s.slice(-4)}`;
}

function extractHtmlTitle(body) {
  const m = String(body || '').match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m ? m[1].replace(/\s+/g, ' ').trim().slice(0, 120) : '';
}

function isHtmlLike(body, contentType = '') {
  const ct = String(contentType || '').toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml')) return true;
  const trimmed = String(body || '').trimStart().slice(0, 200).toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html') || trimmed.includes('<head');
}

function bodySimilarity(lenA, lenB, titleA, titleB) {
  if (lenA === 0 && lenB === 0) return true;
  const maxLen = Math.max(lenA, lenB, 1);
  const diffRatio = Math.abs(lenA - lenB) / maxLen;
  if (titleA && titleB && titleA === titleB && diffRatio < 0.25) return true;
  if (diffRatio < 0.08 && Math.min(lenA, lenB) > 100) return true;
  return false;
}

class HTTPClient {
  constructor(timeout = 5500, allowedHost = '') {
    this.timeout = timeout;
    this.allowedHost = allowedHost.toLowerCase();
    this.cookies = new Map();
    this.sessionHeaders = {
      'User-Agent': 'VAPT-Scanner-DefensiveAudit/3.0',
      Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.7',
      'Accept-Encoding': 'gzip, deflate, br',
      Connection: 'close',
    };
  }

  _mergeCookies(headers) {
    const setCookie = headers['set-cookie'];
    if (!setCookie) return;
    const list = Array.isArray(setCookie) ? setCookie : [setCookie];
    for (const raw of list) {
      const part = String(raw).split(';')[0].trim();
      const idx = part.indexOf('=');
      if (idx > 0) {
        this.cookies.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
      }
    }
  }

  _cookieHeader() {
    if (this.cookies.size === 0) return '';
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  _decodeBody(rawBuf, encoding, cb) {
    const enc = String(encoding || '').toLowerCase();
    if (enc.includes('br') && typeof zlib.brotliDecompress === 'function') {
      zlib.brotliDecompress(rawBuf, (err, decoded) => cb(err ? rawBuf : decoded));
    } else if (enc.includes('gzip')) {
      zlib.gunzip(rawBuf, (err, decoded) => cb(err ? rawBuf : decoded));
    } else if (enc.includes('deflate')) {
      zlib.inflate(rawBuf, (err, decoded) => cb(err ? rawBuf : decoded));
    } else {
      cb(rawBuf);
    }
  }

  _singleRequest(targetUrl, { method = 'GET', data = null, extraHeaders = {}, timeout = null } = {}) {
    return new Promise((resolve) => {
      let parsed;
      try {
        parsed = new URL(targetUrl);
      } catch (err) {
        return resolve({ status: 0, headers: {}, body: '', url: targetUrl, ok: false, error: err.message });
      }

      if (!['http:', 'https:'].includes(parsed.protocol)) {
        return resolve({ status: 0, headers: {}, body: '', url: targetUrl, ok: false, error: 'Blocked protocol' });
      }

      if (this.allowedHost && parsed.hostname.toLowerCase() !== this.allowedHost) {
        return resolve({ status: 0, headers: {}, body: '', url: targetUrl, ok: false, error: 'Cross-host request blocked' });
      }

      const headers = { ...this.sessionHeaders, ...extraHeaders };
      const cookieStr = this._cookieHeader();
      if (cookieStr) headers.Cookie = cookieStr;

      let postBody = null;
      if (data && method.toUpperCase() === 'POST') {
        if (typeof data === 'object' && !Buffer.isBuffer(data)) {
          postBody = Buffer.from(new URLSearchParams(data).toString(), 'utf8');
          headers['Content-Type'] = 'application/x-www-form-urlencoded';
        } else {
          postBody = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
        }
        headers['Content-Length'] = postBody.length;
      }

      const isHttps = parsed.protocol === 'https:';
      const lib = isHttps ? https : http;
      const options = {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: method.toUpperCase(),
        headers,
        timeout: timeout || this.timeout,
        rejectUnauthorized: true,
      };

      const req = lib.request(options, (res) => {
        const chunks = [];
        let totalBytes = 0;
        const maxBytes = 262144; // 256 KB window for accurate HTML/JS/header auditing

        res.on('data', (chunk) => {
          if (totalBytes < maxBytes) {
            const slice = chunk.subarray(0, maxBytes - totalBytes);
            chunks.push(slice);
            totalBytes += slice.length;
          }
        });

        res.on('end', () => {
          const rawBuf = Buffer.concat(chunks);
          this._decodeBody(rawBuf, res.headers['content-encoding'], (buf) => {
            const respHeaders = { ...res.headers };
            this._mergeCookies(respHeaders);
            const body = buf.toString('utf8');
            const status = res.statusCode || 0;
            resolve({
              status,
              headers: respHeaders,
              body,
              url: targetUrl,
              ok: status >= 200 && status < 400,
              raw_size: rawBuf.length,
            });
          });
        });
      });

      req.on('timeout', () => {
        req.destroy();
        resolve({ status: 0, headers: {}, body: '', url: targetUrl, ok: false, error: 'Request timed out' });
      });

      req.on('error', (err) => {
        resolve({ status: 0, headers: {}, body: '', url: targetUrl, ok: false, error: err.message });
      });

      if (postBody) req.write(postBody);
      req.end();
    });
  }

  async request(targetUrl, opts = {}) {
    const { followRedirects = false, maxRedirects = 4 } = opts;
    if (!followRedirects) {
      return this._singleRequest(targetUrl, opts);
    }

    let currentUrl = targetUrl;
    const chain = [];
    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      const resp = await this._singleRequest(currentUrl, opts);
      if (!resp || resp.status === 0) {
        return { ...resp, redirect_chain: chain };
      }
      if ([301, 302, 303, 307, 308].includes(resp.status) && resp.headers.location) {
        chain.push({ url: currentUrl, status: resp.status, location: resp.headers.location });
        try {
          const next = new URL(resp.headers.location, currentUrl);
          if (!['http:', 'https:'].includes(next.protocol)) break;
          if (this.allowedHost && next.hostname.toLowerCase() !== this.allowedHost) break;
          currentUrl = next.toString();
          continue;
        } catch {
          break;
        }
      }
      return { ...resp, redirect_chain: chain };
    }
    return this._singleRequest(currentUrl, opts);
  }
}

class VAPTScanner {
  constructor(targetInfo, scanType = 'full', wordlist = '') {
    if (typeof targetInfo === 'string') {
      const raw = targetInfo.includes('://') ? targetInfo : `https://${targetInfo}`;
      this.parsed = new URL(raw);
      this.target = raw;
      this.hostname = this.parsed.hostname.toLowerCase();
      this.baseUrl = `${this.parsed.protocol}//${this.parsed.host}`;
    } else {
      this.parsed = targetInfo.parsed;
      this.target = targetInfo.normalizedTarget;
      this.hostname = targetInfo.hostname;
      this.baseUrl = targetInfo.baseUrl;
    }

    this.scanType = ['full', 'recon', 'vuln', 'quick'].includes(scanType) ? scanType : 'full';
    this.wordlist = String(wordlist || '');
    this.http = new HTTPClient(this.scanType === 'quick' ? 3500 : 5500, this.hostname);
    this._crawledUrls = [];
    this._crawledForms = [];
    this._crawledParams = {};
    this._homeCache = null;
    this._soft404Cache = null;

    this.COMMON_DIRS = [
      'admin', 'administrator', 'login', 'wp-admin', 'wp-login.php',
      'api', 'v1', 'v2', 'backup', 'backup.zip', 'db.sql', 'dump.sql',
      'config', 'config.php', 'config.json', 'test', 'dev', 'staging',
      'static', 'assets', 'dashboard', 'console', '.git/HEAD', '.git/config',
      '.env', '.env.local', '.env.production', '.htaccess', '.htpasswd',
      'robots.txt', 'sitemap.xml', 'security.txt', '.well-known/security.txt',
      '.well-known/change-password', 'server-status', 'server-info',
      'phpinfo.php', 'info.php', 'README.md', 'package.json', 'composer.json',
      'error.log', 'debug.log', 'logs/error.log', 'crossdomain.xml',
    ];

    this.API_PATTERNS = [
      '/api/', '/api/v1/', '/api/v2/', '/rest/', '/graphql',
      '/swagger', '/swagger.json', '/swagger-ui.html', '/api-docs',
      '/openapi.json', '/v3/api-docs', '/api/health', '/api/status',
      '/api/config', '/api/users', '/actuator', '/actuator/env',
      '/actuator/health', '/wp-json/wp/v2/users',
    ];

    this.COMMON_PORTS = [
      21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445,
      3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
    ];
  }

  _req(url, opts = {}) {
    return this.http.request(url, opts);
  }

  async _getHomeResponse() {
    if (this._homeCache) return this._homeCache;
    const resp = await this._req(this.baseUrl, { followRedirects: true, timeout: 6000 });
    this._homeCache = resp;
    return resp;
  }

  async _getSoft404Baseline() {
    if (this._soft404Cache) return this._soft404Cache;
    const canaryPath = `vapt-not-found-${crypto.randomBytes(6).toString('hex')}`;
    const resp = await this._req(`${this.baseUrl}/${canaryPath}`, { timeout: 3500 });
    const body = (resp && resp.body) || '';
    const ct = String((resp && resp.headers && resp.headers['content-type']) || '').toLowerCase();
    this._soft404Cache = {
      status: resp ? resp.status : 0,
      contentType: ct,
      length: body.length,
      title: extractHtmlTitle(body),
      isSoft404: Boolean(resp && (resp.status === 200 || resp.status === 301 || resp.status === 302)),
      bodySample: body.slice(0, 600),
    };
    return this._soft404Cache;
  }

  _isSoft404Match(resp, baseline) {
    if (!baseline || !baseline.isSoft404 || !resp) return false;
    if (resp.status !== baseline.status) return false;
    const body = resp.body || '';
    const ct = String((resp.headers && resp.headers['content-type']) || '').toLowerCase();
    if (ct && baseline.contentType && ct.split(';')[0] !== baseline.contentType.split(';')[0]) return false;
    return bodySimilarity(body.length, baseline.length, extractHtmlTitle(body), baseline.title);
  }

  _verifySensitiveContent(p, resp) {
    const body = resp.body || '';
    const ct = String((resp.headers && resp.headers['content-type']) || '').toLowerCase();
    const html = isHtmlLike(body, ct);
    const lp = p.toLowerCase();

    if (lp.endsWith('.env') || lp.includes('.env.')) {
      if (html) return { valid: false, reason: 'SPA/HTML fallback' };
      const kvLines = body.split(/\r?\n/).filter((l) => /^[A-Z][A-Z0-9_]{1,40}\s*=/.test(l.trim()));
      return { valid: kvLines.length >= 2, note: kvLines.length >= 2 ? 'Exposed .env configuration file containing key=value entries.' : '' };
    }
    if (lp.includes('.git/head')) {
      const ok = /^(ref:\s+refs\/|[0-9a-f]{40}\b)/i.test(body.trim());
      return { valid: ok, note: ok ? 'Exposed Git repository metadata (.git/HEAD).' : '' };
    }
    if (lp.includes('.git/config')) {
      const ok = body.includes('[core]') || body.includes('[remote ');
      return { valid: ok, note: ok ? 'Exposed Git repository configuration (.git/config).' : '' };
    }
    if (lp.includes('phpinfo') || lp.includes('info.php')) {
      const ok = /php version|phpinfo\(\)|zend engine/i.test(body);
      return { valid: ok, note: ok ? 'Exposed phpinfo() diagnostic page disclosing runtime configuration.' : '' };
    }
    if (lp.includes('server-status')) {
      const ok = /apache server status/i.test(body);
      return { valid: ok, note: ok ? 'Exposed Apache server-status endpoint.' : '' };
    }
    if (lp.includes('server-info')) {
      const ok = /apache server information/i.test(body);
      return { valid: ok, note: ok ? 'Exposed Apache server-info endpoint.' : '' };
    }
    if (lp.endsWith('package.json') || lp.endsWith('composer.json')) {
      if (html) return { valid: false, reason: 'HTML fallback' };
      try {
        const parsed = JSON.parse(body);
        const ok = Boolean(parsed && (parsed.dependencies || parsed.require || parsed.name));
        return { valid: ok, note: ok ? `Exposed ${p} dependency manifest.` : '' };
      } catch {
        return { valid: false };
      }
    }
    if (lp.endsWith('.sql')) {
      const ok = !html && /(create table|insert into|mysqldump|postgresql database dump)/i.test(body);
      return { valid: ok, note: ok ? 'Exposed SQL database dump.' : '' };
    }
    if (lp.endsWith('.log')) {
      const ok = !html && /(\d{4}-\d{2}-\d{2}|\[\w{3}\s+\w{3}\s+\d{1,2}|error|exception|warn)/i.test(body);
      return { valid: ok, note: ok ? 'Exposed application/server log file.' : '' };
    }
    if (lp.endsWith('.zip')) {
      const ok = !html && (ct.includes('zip') || ct.includes('octet-stream'));
      return { valid: ok, note: ok ? 'Exposed backup archive file.' : '' };
    }
    if (lp.includes('.htpasswd')) {
      const ok = !html && /^[^:\s]+:(\$apr1\$|\$2[aby]\$|\$5\$|\$6\$)/m.test(body);
      return { valid: ok, note: ok ? 'Exposed .htpasswd credentials file.' : '' };
    }
    return { valid: true, note: '' };
  }

  _extractParams(rawUrl) {
    try {
      const u = new URL(rawUrl);
      return Array.from(new Set(Array.from(u.searchParams.keys())));
    } catch {
      return [];
    }
  }

  _injectParam(rawUrl, param, value) {
    try {
      const u = new URL(rawUrl);
      u.searchParams.set(param, value);
      return u.toString();
    } catch {
      return rawUrl;
    }
  }

  _isSameHost(rawUrl) {
    try {
      return new URL(rawUrl).hostname.toLowerCase() === this.hostname;
    } catch {
      return false;
    }
  }

  _normalizeUrl(rawUrl, base = null) {
    const clean = String(rawUrl || '').trim();
    const u = new URL(clean, base || this.baseUrl);
    u.hash = '';
    const str = u.toString();
    return str.endsWith('/') && str !== `${this.baseUrl}/` ? str.slice(0, -1) : str;
  }

  _normalizeHeaders(headers = {}) {
    const normalized = {};
    for (const [k, v] of Object.entries(headers)) {
      normalized[k.toLowerCase()] = Array.isArray(v) ? v.join('; ') : String(v);
    }
    return normalized;
  }

  _baseDomain() {
    if (net.isIP(this.hostname)) return null;
    const parts = this.hostname.split('.');
    return parts.length >= 2 ? parts.slice(-2).join('.') : this.hostname;
  }

  _finding(data) {
    return {
      confidence: data.confidence || 'High',
      cwe: data.cwe || '',
      owasp: data.owasp || '',
      ...data,
    };
  }

  // ── Phase 1: Reconnaissance ───────────────────────────────────────────────

  async detectTechnologies() {
    const result = {
      server: 'Unknown',
      cms: '',
      frameworks: [],
      languages: [],
      libraries: [],
      headers: {},
      interesting_headers: {},
      powered_by: '',
      cookie_flags: { httponly: false, secure: false, samesite: false },
      redirect_chain: [],
    };

    const resp = await this._getHomeResponse();
    if (!resp || resp.status === 0) return result;

    const headers = this._normalizeHeaders(resp.headers);
    const body = resp.body || '';
    const bodyLower = body.toLowerCase();
    const rawCookieStr = Array.isArray(resp.headers['set-cookie'])
      ? resp.headers['set-cookie'].join(' ').toLowerCase()
      : String(resp.headers['set-cookie'] || '').toLowerCase();

    result.headers = resp.headers || {};
    result.server = headers.server || 'Unknown';
    result.powered_by = headers['x-powered-by'] || '';
    result.redirect_chain = resp.redirect_chain || [];

    const cmsSigs = {
      WordPress: ['wp-content/', 'wp-includes/', '/wp-json/', 'content="wordpress'],
      Joomla: ['/components/com_', '/modules/mod_', 'content="joomla'],
      Drupal: ['drupal-settings-json', '/sites/default/files/', 'content="drupal'],
      Magento: ['mage/cookies', 'static/version', 'x-magento-'],
      Shopify: ['cdn.shopify.com', 'shopify-features', 'x-shopid'],
      Webflow: ['website-files.com', 'content="webflow'],
      Ghost: ['content="ghost ', '/ghost/api/'],
    };
    for (const [cms, sigs] of Object.entries(cmsSigs)) {
      if (sigs.some((s) => bodyLower.includes(s) || JSON.stringify(headers).toLowerCase().includes(s))) {
        result.cms = cms;
        break;
      }
    }

    const fwChecks = [
      ['Express', () => /express/i.test(headers['x-powered-by'] || '') || rawCookieStr.includes('connect.sid')],
      ['Next.js', () => bodyLower.includes('__next_data__') || bodyLower.includes('/_next/static/') || /next\.js/i.test(headers['x-powered-by'] || '')],
      ['Nuxt.js', () => bodyLower.includes('__nuxt__') || bodyLower.includes('/_nuxt/')],
      ['Django', () => bodyLower.includes('csrfmiddlewaretoken') || rawCookieStr.includes('csrftoken') || rawCookieStr.includes('sessionid')],
      ['Laravel', () => rawCookieStr.includes('laravel_session') || rawCookieStr.includes('xsrf-token')],
      ['Ruby on Rails', () => bodyLower.includes('authenticity_token') || Boolean(headers['x-runtime'])],
      ['ASP.NET', () => bodyLower.includes('__viewstate') || bodyLower.includes('__eventvalidation') || Boolean(headers['x-aspnet-version'])],
      ['Spring', () => rawCookieStr.includes('jsessionid')],
      ['Flask/Werkzeug', () => /werkzeug/i.test(headers.server || '')],
      ['React', () => bodyLower.includes('data-reactroot') || bodyLower.includes('__react')],
      ['Angular', () => bodyLower.includes('ng-version=') || bodyLower.includes('ng-app=')],
      ['Vue.js', () => bodyLower.includes('data-v-') || bodyLower.includes('__vue__')],
    ];
    for (const [fw, check] of fwChecks) {
      if (check()) result.frameworks.push(fw);
    }

    const langChecks = [
      ['PHP', () => /php\//i.test(headers['x-powered-by'] || '') || rawCookieStr.includes('phpsessid') || /\.php(\?|"|'|$)/i.test(body)],
      ['Node.js', () => /express|next\.js/i.test(headers['x-powered-by'] || '') || rawCookieStr.includes('connect.sid')],
      ['Python', () => /python|gunicorn|uvicorn|werkzeug|django/i.test(`${headers.server || ''} ${headers['x-powered-by'] || ''}`) || bodyLower.includes('csrfmiddlewaretoken')],
      ['Java', () => rawCookieStr.includes('jsessionid') || /\.jsp(\?|"|'|$)/i.test(body)],
      ['ASP.NET / .NET', () => Boolean(headers['x-aspnet-version'] || headers['x-aspnetmvc-version']) || /\.aspx(\?|"|'|$)/i.test(body)],
      ['Ruby', () => /phusion passenger|puma|unicorn/i.test(headers.server || '') || Boolean(headers['x-runtime'])],
    ];
    for (const [lang, check] of langChecks) {
      if (check()) result.languages.push(lang);
    }

    // Detect client-side library versions from URLs and generator tags
    result.libraries = this._detectLibraries(body);

    const secHeaders = [
      'x-frame-options',
      'content-security-policy',
      'x-xss-protection',
      'strict-transport-security',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
      'cross-origin-opener-policy',
      'cross-origin-resource-policy',
    ];
    for (const h of secHeaders) {
      result.interesting_headers[h] = headers[h] || 'MISSING';
    }

    const rawCookies = resp.headers && resp.headers['set-cookie'];
    const cookieList = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
    if (cookieList.length > 0) {
      result.cookie_flags = {
        httponly: cookieList.every((c) => c.toLowerCase().includes('httponly')),
        secure: cookieList.every((c) => c.toLowerCase().includes('secure')),
        samesite: cookieList.every((c) => c.toLowerCase().includes('samesite')),
      };
    }

    return result;
  }

  _detectLibraries(body) {
    const libs = [];
    const seen = new Set();
    const patterns = [
      { name: 'jQuery', regex: /jquery[-.]([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.js/i, minSafe: '3.5.0', advisory: 'jQuery < 3.5.0 is affected by known DOM XSS vulnerabilities (CVE-2020-11022 / CVE-2020-11023).' },
      { name: 'Bootstrap', regex: /bootstrap[-.]([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.bundle)?(?:\.min)?\.(?:js|css)/i, minSafe: '4.6.2', advisory: 'Older Bootstrap releases contain known XSS issues in tooltip/popover/carousel handling.' },
      { name: 'AngularJS', regex: /angular(?:js)?[-./]([1]\.[0-9]+\.[0-9]+)/i, minSafe: '99.0.0', advisory: 'AngularJS 1.x reached End-of-Life (Dec 2021) and receives no security updates.' },
      { name: 'Lodash', regex: /lodash[-./]([0-9]+\.[0-9]+\.[0-9]+)/i, minSafe: '4.17.21', advisory: 'Lodash < 4.17.21 has known prototype pollution and ReDoS vulnerabilities.' },
      { name: 'Moment.js', regex: /moment[-./]([0-9]+\.[0-9]+\.[0-9]+)/i, minSafe: '2.29.4', advisory: 'Moment.js < 2.29.4 is affected by path traversal / ReDoS advisories (consider Luxon/Day.js).' },
      { name: 'Vue.js', regex: /vue[-./]([2]\.[0-9]+\.[0-9]+)/i, minSafe: '3.0.0', advisory: 'Vue.js 2.x reached End-of-Life (Dec 2023) and no longer receives upstream security patches.' },
      { name: 'WordPress', regex: /name=["']generator["'][^>]*content=["']WordPress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, minSafe: '6.5.0', advisory: 'WordPress version disclosed in HTML generator tag; verify core and plugins are up to date.' },
    ];
    for (const pat of patterns) {
      const m = String(body || '').match(pat.regex);
      if (m && m[1] && !seen.has(pat.name)) {
        seen.add(pat.name);
        const outdated = compareSemver(m[1], pat.minSafe) < 0;
        libs.push({
          name: pat.name,
          version: m[1],
          outdated,
          min_safe: pat.minSafe === '99.0.0' ? 'Migrate to modern framework' : pat.minSafe,
          advisory: outdated ? pat.advisory : '',
        });
      }
    }
    return libs;
  }

  async crawl(maxDepth = null, maxLinks = null) {
    const depthLimit = maxDepth ?? (this.scanType === 'quick' ? 1 : 2);
    const linkLimit = maxLinks ?? (this.scanType === 'quick' ? 15 : 45);
    const visited = new Set();
    const foundLinks = [];
    const foundForms = [];
    const paramMap = {};
    const queue = [{ url: this.baseUrl, depth: 0 }];

    while (queue.length > 0 && visited.size < linkLimit) {
      const { url, depth } = queue.shift();
      const cleanUrl = url.split('#')[0];
      if (visited.has(cleanUrl) || depth > depthLimit) continue;
      visited.add(cleanUrl);

      const resp = cleanUrl === this.baseUrl ? await this._getHomeResponse() : await this._req(cleanUrl, { timeout: 4000 });
      if (!resp || resp.status === 0) continue;

      const body = resp.body || '';
      const params = this._extractParams(cleanUrl);
      if (params.length > 0) paramMap[cleanUrl] = params;

      const linkRegex = /(?:href|action)\s*=\s*["']([^"'#][^"']*)["']/gi;
      let m;
      while ((m = linkRegex.exec(body)) !== null) {
        const trimmed = m[1].trim();
        if (
          !trimmed ||
          trimmed.startsWith('mailto:') ||
          trimmed.startsWith('tel:') ||
          trimmed.startsWith('javascript:') ||
          trimmed.startsWith('data:')
        ) {
          continue;
        }
        if (/\.(png|jpg|jpeg|gif|svg|webp|ico|woff2?|ttf|eot|pdf|zip|mp4|css)(\?|$)/i.test(trimmed)) {
          continue;
        }
        try {
          const abs = this._normalizeUrl(trimmed, cleanUrl);
          if (this._isSameHost(abs) && !visited.has(abs)) {
            if (!foundLinks.includes(abs)) foundLinks.push(abs);
            if (depth + 1 <= depthLimit && queue.length < linkLimit) {
              queue.push({ url: abs, depth: depth + 1 });
            }
            const lp = this._extractParams(abs);
            if (lp.length > 0) paramMap[abs] = lp;
          }
        } catch {
          // ignore malformed links
        }
      }

      const formRegex = /<form([^>]*)>([\s\S]*?)<\/form>/gi;
      let fm;
      while ((fm = formRegex.exec(body)) !== null) {
        const attrs = fm[1] || '';
        const formHtml = fm[2] || '';
        const actionM = attrs.match(/action\s*=\s*["']([^"']*)["']/i);
        const methodM = attrs.match(/method\s*=\s*["']([^"']*)["']/i);
        const rawAction = actionM ? actionM[1] : cleanUrl;
        let absAction = cleanUrl;
        try {
          absAction = this._normalizeUrl(rawAction, cleanUrl);
        } catch {
          absAction = cleanUrl;
        }
        const method = methodM ? methodM[1].toUpperCase() : 'GET';
        const inputs = [];
        const inpRegex = /<(?:input|select|textarea)[^>]*>/gi;
        let im;
        while ((im = inpRegex.exec(formHtml)) !== null) {
          const tag = im[0];
          const nameM = tag.match(/name\s*=\s*["']([^"']*)["']/i);
          if (!nameM) continue;
          const valM = tag.match(/value\s*=\s*["']([^"']*)["']/i);
          const typeM = tag.match(/type\s*=\s*["']([^"']*)["']/i);
          const acM = tag.match(/autocomplete\s*=\s*["']([^"']*)["']/i);
          inputs.push({
            name: nameM[1],
            type: typeM ? typeM[1].toLowerCase() : 'text',
            value: valM ? valM[1] : '',
            autocomplete: acM ? acM[1].toLowerCase() : '',
          });
        }
        if (inputs.length > 0) {
          foundForms.push({ action: absAction, raw_action: rawAction, method, inputs, source_url: cleanUrl });
        }
      }
    }

    this._crawledUrls = foundLinks;
    this._crawledForms = foundForms;
    this._crawledParams = paramMap;

    return {
      links: foundLinks,
      forms: foundForms,
      pages_crawled: visited.size,
      param_urls: paramMap,
    };
  }

  async discoverSubdomains() {
    const commonSubs = [
      'www', 'mail', 'ftp', 'admin', 'api', 'dev', 'staging', 'test',
      'portal', 'vpn', 'blog', 'shop', 'app', 'secure', 'auth', 'cdn',
      'docs', 'status', 'beta', 'sandbox', 'git', 'ci', 'grafana',
    ];
    const baseDomain = this._baseDomain();
    if (!baseDomain || this.hostname === 'localhost') {
      return { found: [], checked: commonSubs.length, base_domain: this.hostname };
    }
    const found = [];

    await Promise.all(
      commonSubs.map(async (sub) => {
        const subdomain = `${sub}.${baseDomain}`;
        try {
          const res = await dns.lookup(subdomain);
          if (res && res.address && !isPrivateOrReservedIp(res.address)) {
            found.push({ subdomain, ip: res.address, status: 'resolved' });
          }
        } catch {
          // unresolved subdomain
        }
      })
    );
    return { found, checked: commonSubs.length, base_domain: baseDomain };
  }

  async fuzzDirectories(wordlist = '') {
    const dirs = [...this.COMMON_DIRS];
    if (wordlist) {
      const extras = wordlist
        .split('\n')
        .map((w) => w.trim().replace(/^\/+/, '').slice(0, 80))
        .filter((w) => w && /^[a-zA-Z0-9._\-/]+$/.test(w))
        .slice(0, 50);
      dirs.push(...extras);
    }
    const uniqueDirs = Array.from(new Set(dirs));
    const found = [];
    const interesting = [];
    const baseline = await this._getSoft404Baseline();
    let soft404Filtered = 0;

    const sensitiveKeywords = ['.env', '.git', 'phpinfo', 'info.php', 'backup', '.sql', 'config.php', 'config.json', '.htpasswd', 'server-status', 'server-info', '.log'];

    const checkOne = async (p) => {
      const url = `${this.baseUrl}/${p.replace(/^\/+/, '')}`;
      const resp = await this._req(url, { timeout: 3000 });
      if (!resp || resp.status === 0 || resp.status === 404 || resp.status === 410) return;

      // Eliminate SPA / custom soft-404 catch-all responses
      if (this._isSoft404Match(resp, baseline)) {
        soft404Filtered += 1;
        return;
      }

      const bodyLower = (resp.body || '').toLowerCase();
      const dirListing =
        bodyLower.includes('index of /') ||
        bodyLower.includes('directory listing for') ||
        /<title>index of\b/i.test(resp.body || '');

      const isSensitive = sensitiveKeywords.some((kw) => p.toLowerCase().includes(kw));
      let critical = false;
      let note = '';

      if (resp.status === 200 && isSensitive) {
        const sig = this._verifySensitiveContent(p, resp);
        if (!sig.valid) {
          soft404Filtered += 1;
          return;
        }
        critical = true;
        note = sig.note || 'Confirmed sensitive resource accessible (HTTP 200).';
      } else if (dirListing) {
        note = 'Directory listing appears enabled.';
      } else if (p.toLowerCase() === 'robots.txt' && resp.status === 200) {
        const sensitiveDisallows = (resp.body || '')
          .split(/\r?\n/)
          .filter((l) => /^\s*disallow:\s*\/(admin|backup|internal|private|config|\.env|\.git|api\/internal|dashboard|secret)/i.test(l))
          .slice(0, 5)
          .map((l) => l.trim());
        if (sensitiveDisallows.length) {
          note = `Lists sensitive paths: ${sensitiveDisallows.join(', ')}`;
        }
      } else if (p.toLowerCase().includes('security.txt') && resp.status === 200) {
        note = /contact:/i.test(resp.body || '') ? 'Valid security.txt policy present (RFC 9116).' : 'security.txt accessible.';
      }

      const entry = {
        path: p,
        url,
        status: resp.status,
        size: (resp.body || '').length,
        interesting: critical || dirListing || [200, 201, 401, 403, 500].includes(resp.status),
        directory_listing: dirListing,
        critical,
        note,
      };
      found.push(entry);
      if (entry.interesting) interesting.push(entry);
    };

    const batchSize = 6;
    for (let i = 0; i < uniqueDirs.length; i += batchSize) {
      await Promise.all(uniqueDirs.slice(i, i + batchSize).map(checkOne));
    }

    return {
      found,
      total_checked: uniqueDirs.length,
      interesting,
      soft_404_filtered: soft404Filtered,
    };
  }

  // ── Phase 2: Enumeration ──────────────────────────────────────────────────

  async scanPorts() {
    let hostIp = this.hostname;
    try {
      const res = await dns.lookup(this.hostname);
      if (res && res.address) hostIp = res.address;
    } catch {
      // keep hostname
    }

    const ports = this.scanType === 'quick' ? [80, 443, 8080, 8443] : this.COMMON_PORTS;
    const open = [];
    const closed = [];

    const checkPort = (port) =>
      new Promise((resolve) => {
        const sock = new net.Socket();
        let settled = false;
        const done = (isOpen) => {
          if (settled) return;
          settled = true;
          sock.destroy();
          resolve({ port, isOpen });
        };
        sock.setTimeout(900);
        sock.once('connect', () => done(true));
        sock.once('timeout', () => done(false));
        sock.once('error', () => done(false));
        sock.connect(port, this.hostname);
      });

    const results = await Promise.all(ports.map(checkPort));
    for (const r of results) {
      if (r.isOpen) open.push(r.port);
      else closed.push(r.port);
    }

    return { host: this.hostname, ip: hostIp, open, closed, total_scanned: ports.length };
  }

  async enumerateServices(openPorts = []) {
    const portMap = {
      21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
      80: 'HTTP', 110: 'POP3', 139: 'NetBIOS', 143: 'IMAP',
      443: 'HTTPS', 445: 'SMB', 3000: 'HTTP-Dev', 3306: 'MySQL',
      3389: 'RDP', 5000: 'HTTP-Dev', 5432: 'PostgreSQL', 5900: 'VNC',
      6379: 'Redis', 8000: 'HTTP-Alt', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
      9200: 'Elasticsearch', 27017: 'MongoDB',
    };
    const services = {};
    for (const port of openPorts) {
      const banner = await this._grabBanner(this.hostname, port);
      services[port] = {
        service: portMap[port] || 'Unknown',
        banner: String(banner || '').replace(/[^\x20-\x7E\r\n]/g, '').trim(),
        risk: this._assessServiceRisk(port),
      };
    }
    return services;
  }

  _grabBanner(host, port) {
    if (port === 443 || port === 8443) return Promise.resolve('SSL/TLS Service');
    return new Promise((resolve) => {
      const sock = new net.Socket();
      let buf = '';
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        sock.destroy();
        resolve(val);
      };
      sock.setTimeout(1500);
      sock.on('connect', () => {
        if ([80, 3000, 5000, 8000, 8080].includes(port)) {
          sock.write(`HEAD / HTTP/1.0\r\nHost: ${host}\r\n\r\n`);
        }
      });
      sock.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        if (buf.length >= 240) done(buf.trim().slice(0, 240));
      });
      sock.on('end', () => done(buf.trim().slice(0, 240)));
      sock.on('timeout', () => done(buf.trim().slice(0, 240)));
      sock.on('error', () => done(''));
      sock.connect(port, host);
    });
  }

  _assessServiceRisk(port) {
    if ([23, 21, 3389, 5900, 6379, 27017, 9200].includes(port)) return 'High';
    if ([22, 3306, 5432, 445, 5000, 3000].includes(port)) return 'Medium';
    return 'Low';
  }

  async detectOS() {
    const hints = { os: 'Unknown', confidence: 'Low', hints: [] };
    const resp = await this._getHomeResponse();
    if (resp && resp.headers) {
      const server = String(resp.headers.server || '').toLowerCase();
      if (server.includes('win') || server.includes('iis')) {
        hints.os = 'Windows';
        hints.confidence = 'Medium';
        hints.hints.push(`Server header: ${server}`);
      } else if (['ubuntu', 'debian', 'centos', 'fedora', 'red hat', 'alpine'].some((d) => server.includes(d))) {
        hints.os = 'Linux';
        hints.confidence = 'High';
        hints.hints.push(`Server header reveals distro: ${server}`);
      } else if (server.includes('apache') || server.includes('nginx')) {
        hints.os = 'Linux (probable)';
        hints.confidence = 'Medium';
        hints.hints.push(`Server: ${server}`);
      } else if (server.includes('cloudflare')) {
        hints.os = 'Behind Cloudflare Edge/WAF';
        hints.confidence = 'High';
        hints.hints.push(`Edge proxy detected: ${server}`);
      }
    }
    return hints;
  }

  // ── Phase 3: Defensive Vulnerability & Configuration Audits ──────────────

  _collectTargets() {
    const targets = [];
    for (const [url, params] of Object.entries(this._crawledParams)) {
      for (const param of params) {
        targets.push({ url, param, method: 'GET', formData: null, source: 'url_param' });
      }
    }
    return targets.slice(0, 15);
  }

  _classifyReflectionContext(body, probe) {
    const idx = body.indexOf(probe);
    if (idx === -1) return 'none';
    const before = body.slice(Math.max(0, idx - 120), idx).toLowerCase();
    if (/<script[^>]*>[^<]*$/i.test(before)) return 'script-tag';
    if (/<!--[\s\S]*$/i.test(before) && !before.includes('-->')) return 'html-comment';
    if (/<[a-z][^>]*=["'][^"']*$/i.test(before)) return 'html-attribute';
    return 'html-body';
  }

  // Safe, non-destructive reflection check with baseline comparison & context detection
  async testXss() {
    const findings = [];
    const tested = new Set();
    const targets = this._collectTargets();

    for (const t of targets) {
      const key = `${t.url}::${t.param}`;
      if (tested.has(key)) continue;
      tested.add(key);

      const canary = `vaptcheck${crypto.randomBytes(4).toString('hex')}`;
      const probe = `${canary}"'<>`;

      const baseline = await this._req(t.url, { timeout: 3500 });
      const testResp = await this._req(this._injectParam(t.url, t.param, probe), { timeout: 3500 });
      if (!testResp || testResp.status === 0 || !testResp.body) continue;

      const baseBody = (baseline && baseline.body) || '';
      const testBody = testResp.body;
      const contentType = String((testResp.headers && testResp.headers['content-type']) || '').toLowerCase();

      if (contentType.includes('text/html') && !baseBody.includes(canary)) {
        if (testBody.includes(probe)) {
          const ctx = this._classifyReflectionContext(testBody, probe);
          findings.push(
            this._finding({
              type: 'Unencoded Output Reflection (XSS Risk)',
              url: t.url,
              parameter: t.param,
              method: 'GET',
              payload: probe,
              confidence: 'Confirmed',
              cwe: 'CWE-79',
              owasp: 'A05:2025',
              evidence: `Benign canary reflected unencoded inside ${ctx} context (" ' < > preserved verbatim in HTML).`,
              severity: ctx === 'script-tag' ? 'Critical' : 'High',
              cvss: ctx === 'script-tag' ? 8.2 : 7.4,
              remediation: 'Apply context-aware output encoding and enforce a strict nonce/hash Content-Security-Policy.',
            })
          );
        } else if (testBody.includes(`${canary}"`) || testBody.includes(`${canary}'`)) {
          findings.push(
            this._finding({
              type: 'Partial Unencoded Quote Reflection (Review XSS)',
              url: t.url,
              parameter: t.param,
              method: 'GET',
              payload: probe,
              confidence: 'Medium',
              cwe: 'CWE-79',
              owasp: 'A05:2025',
              evidence: 'Angle brackets were encoded/filtered, but raw quote characters were reflected unencoded.',
              severity: 'Medium',
              cvss: 5.4,
              remediation: 'Ensure attribute-context encoding escapes quotes (", \') in addition to < and >.',
            })
          );
        }
      }
    }

    // Check client-side DOM sink/source patterns (skip if DOMPurify sanitization is present)
    const checkUrls = [this.baseUrl, ...this._crawledUrls.slice(0, 4)];
    const sinks = [/document\.write\s*\(/i, /\.innerHTML\s*=/i, /\.outerHTML\s*=/i, /\beval\s*\(/i];
    const sources = [/location\.search/i, /location\.hash/i, /document\.referrer/i, /document\.URL/i];
    for (const url of checkUrls) {
      const resp = url === this.baseUrl ? await this._getHomeResponse() : await this._req(url, { timeout: 3500 });
      if (!resp || !resp.body) continue;
      const body = resp.body;
      if (/dompurify\.sanitize/i.test(body)) continue;
      const matchedSink = sinks.find((r) => r.test(body));
      const matchedSource = sources.find((r) => r.test(body));
      if (matchedSink && matchedSource) {
        findings.push(
          this._finding({
            type: 'DOM-Based XSS Sink/Source Pattern (Review)',
            url,
            parameter: 'N/A (client-side)',
            method: 'GET',
            payload: 'N/A',
            confidence: 'Low',
            cwe: 'CWE-79',
            owasp: 'A05:2025',
            evidence: `Client script combines URL source (${matchedSource.source}) with DOM sink (${matchedSink.source}) without obvious DOMPurify sanitization.`,
            severity: 'Medium',
            cvss: 6.1,
            remediation: 'Prefer textContent over innerHTML, avoid eval()/document.write(), and sanitize HTML via DOMPurify.',
          })
        );
        break;
      }
    }

    return {
      findings,
      payloads_tested: targets.length,
      targets_tested: tested.size,
      total_found: findings.length,
    };
  }

  // Safe error-leakage / database-exception check with baseline comparison (zero false positives)
  async testSqli() {
    const findings = [];
    const tested = new Set();
    const targets = this._collectTargets();
    const errorPatterns = [
      { label: 'MySQL syntax error', regex: /you have an error in your sql syntax/i },
      { label: 'MySQL runtime warning', regex: /warning:\s*(?:mysql_|mysqli_)/i },
      { label: 'MSSQL unclosed quote', regex: /unclosed quotation mark after the character string/i },
      { label: 'Oracle quoted string error', regex: /quoted string not properly terminated/i },
      { label: 'Oracle ORA error', regex: /\bora-\d{5}\b/i },
      { label: 'PostgreSQL syntax error', regex: /pg::syntaxerror|syntax error at or near/i },
      { label: 'SQLite error', regex: /sqlite3?::?(?:exception|operationalerror)|sqlite_error/i },
      { label: 'PHP PDO exception', regex: /pdoexception|sqlstate\[[a-z0-9]{5}\]/i },
      { label: 'MongoDB query error', regex: /mongo(?:error|servererror)|cast to objectid failed/i },
      { label: 'Generic SQL syntax error', regex: /sql syntax.*?near/i },
    ];

    for (const t of targets) {
      const key = `${t.url}::${t.param}`;
      if (tested.has(key)) continue;
      tested.add(key);

      const baseline = await this._req(t.url, { timeout: 3500 });
      const baseBody = (baseline && baseline.body) || '';
      const resp = await this._req(this._injectParam(t.url, t.param, 'invalid_syntax_check"\''), { timeout: 3500 });
      if (!resp || !resp.body) continue;

      const matched = errorPatterns.find((p) => !p.regex.test(baseBody) && p.regex.test(resp.body));
      if (matched) {
        findings.push(
          this._finding({
            type: 'Verbose Database Error Exposure (SQLi Indicator)',
            url: t.url,
            parameter: t.param,
            method: 'GET',
            payload: 'Syntax indicator check',
            confidence: 'Confirmed',
            cwe: 'CWE-89',
            owasp: 'A05:2025',
            evidence: `New database error triggered under quote probe (absent on baseline): ${matched.label}.`,
            severity: 'High',
            cvss: 8.6,
            remediation: 'Use parameterized queries / prepared statements everywhere and suppress verbose DB errors in production.',
          })
        );
      }
    }

    return {
      findings,
      payloads_tested: targets.length,
      targets_tested: tested.size,
      total_found: findings.length,
    };
  }

  // Safe file-path parameter hygiene review
  async testLfi() {
    const findings = [];
    const fileParamNames = ['file', 'path', 'page', 'template', 'include', 'doc', 'view', 'download', 'attachment'];
    const tested = new Set();

    for (const [url, params] of Object.entries(this._crawledParams).slice(0, 15)) {
      for (const param of params) {
        if (fileParamNames.some((fp) => param.toLowerCase().includes(fp))) {
          const key = `${url}::${param}`;
          if (tested.has(key)) continue;
          tested.add(key);
          findings.push(
            this._finding({
              type: 'Path Parameter Review (LFI Risk Area)',
              url,
              parameter: param,
              method: 'GET',
              payload: 'N/A (static parameter audit)',
              confidence: 'Low',
              cwe: 'CWE-22',
              owasp: 'A01:2025',
              evidence: `Parameter "${param}" appears to reference file/template names; verify strict allowlist validation.`,
              severity: 'Medium',
              cvss: 5.3,
              remediation: 'Restrict file/template parameters to an explicit server-side allowlist and verify canonical resolved paths.',
            })
          );
        }
      }
    }

    return { findings, targets_tested: tested.size, total_found: findings.length };
  }

  // Safe object-reference parameter hygiene review
  async testIdor() {
    const findings = [];
    const idParams = ['id', 'user_id', 'uid', 'account_id', 'order_id', 'doc_id', 'file_id', 'invoice_id', 'tenant_id'];
    for (const [url, params] of Object.entries(this._crawledParams).slice(0, 15)) {
      for (const param of params) {
        if (idParams.includes(param.toLowerCase()) || param.toLowerCase().endsWith('_id')) {
          findings.push(
            this._finding({
              type: 'Direct Object Reference Parameter (Review Authorization)',
              url,
              parameter: param,
              payload: 'N/A',
              confidence: 'Low',
              cwe: 'CWE-639',
              owasp: 'A01:2025',
              evidence: `Parameter "${param}" references an object identifier; confirm server-side ownership checks.`,
              severity: 'Low',
              cvss: 3.1,
              remediation: 'Enforce strict per-object authorization checks on every resource endpoint and prefer unguessable UUIDs.',
            })
          );
        }
      }
    }
    return { findings, patterns_tested: findings.length };
  }

  async checkCsrf() {
    const findings = [];
    const csrfNames = ['csrf', 'csrf_token', '_csrf', '_token', 'authenticity_token', 'csrfmiddlewaretoken', 'xsrf', '__requestverificationtoken'];
    const seen = new Set();

    for (const form of this._crawledForms) {
      if ((form.method || 'GET').toUpperCase() !== 'POST') continue;
      const inputs = form.inputs || [];
      const hasCsrf = inputs.some((inp) =>
        csrfNames.some((ct) => String(inp.name || '').toLowerCase().includes(ct))
      );
      if (!hasCsrf && !seen.has(form.action)) {
        seen.add(form.action);
        findings.push(
          this._finding({
            type: 'Missing CSRF Token on POST Form',
            url: form.action,
            parameter: 'N/A',
            method: 'POST',
            payload: 'N/A',
            confidence: 'High',
            cwe: 'CWE-352',
            owasp: 'A06:2025',
            evidence: `State-changing POST form at ${form.action} lacks an anti-CSRF hidden input field.`,
            severity: 'Medium',
            cvss: 5.4,
            remediation: 'Add unpredictable per-session CSRF tokens, verify Origin/Referer, and set SameSite=Lax/Strict on session cookies.',
          })
        );
      }
    }
    return { findings, forms_checked: this._crawledForms.length };
  }

  async checkOpenRedirect() {
    const findings = [];
    const redirectParams = ['redirect', 'return', 'next', 'url', 'goto', 'dest', 'return_url', 'continue', 'redir', 'forward'];
    for (const [url, params] of Object.entries(this._crawledParams).slice(0, 12)) {
      for (const param of params) {
        if (redirectParams.some((rp) => param.toLowerCase().includes(rp))) {
          const resp = await this._req(this._injectParam(url, param, 'https://example.invalid'), { timeout: 3000 });
          const loc = String((resp && resp.headers && resp.headers.location) || '');
          let externalHostMatch = false;
          if (loc) {
            try {
              externalHostMatch = new URL(loc, url).hostname.toLowerCase() === 'example.invalid';
            } catch {
              externalHostMatch = false;
            }
          }
          if (resp && [301, 302, 303, 307, 308].includes(resp.status) && externalHostMatch) {
            findings.push(
              this._finding({
                type: 'Open Redirect',
                url,
                parameter: param,
                payload: 'https://example.invalid',
                confidence: 'Confirmed',
                cwe: 'CWE-601',
                owasp: 'A01:2025',
                evidence: `HTTP ${resp.status} Location header redirected directly to untrusted host: ${loc}`,
                severity: 'Medium',
                cvss: 6.1,
                remediation: 'Validate redirect targets against an explicit allowlist of relative paths or trusted hosts.',
              })
            );
          }
        }
      }
    }
    return { findings };
  }

  _auditCsp(csp) {
    const findings = [];
    const directives = {};
    for (const rawPart of csp.split(';')) {
      const part = rawPart.trim();
      if (!part) continue;
      const tokens = part.split(/\s+/);
      const name = tokens[0].toLowerCase();
      directives[name] = tokens.slice(1);
    }

    const scriptSrc = directives['script-src'] || directives['default-src'] || [];
    const hasNonceOrHash = scriptSrc.some((t) => /^'(?:nonce|sha256|sha384|sha512)-/i.test(t));
    const hasStrictDynamic = scriptSrc.includes("'strict-dynamic'");

    if (scriptSrc.includes("'unsafe-eval'")) {
      findings.push(
        this._finding({
          type: "CSP Allows 'unsafe-eval'",
          header: 'content-security-policy',
          confidence: 'Confirmed',
          cwe: 'CWE-693',
          owasp: 'A02:2025',
          description: "CSP script-src/default-src permits 'unsafe-eval', allowing dynamic string-to-code execution.",
          evidence: `script-src/default-src: ${scriptSrc.join(' ').slice(0, 140)}`,
          severity: 'Medium',
          cvss: 5.3,
          remediation: "Remove 'unsafe-eval' and refactor eval()/new Function() usage.",
        })
      );
    }
    if (scriptSrc.includes("'unsafe-inline'") && !hasNonceOrHash && !hasStrictDynamic) {
      findings.push(
        this._finding({
          type: "CSP Allows 'unsafe-inline' Scripts Without Nonce/Hash",
          header: 'content-security-policy',
          confidence: 'Confirmed',
          cwe: 'CWE-693',
          owasp: 'A02:2025',
          description: "Inline scripts are allowed globally without cryptographic nonces or hashes, weakening XSS protection.",
          evidence: `script-src/default-src: ${scriptSrc.join(' ').slice(0, 140)}`,
          severity: 'Medium',
          cvss: 5.4,
          remediation: "Use per-request nonces ('nonce-...') or SHA-256 hashes instead of 'unsafe-inline'.",
        })
      );
    }
    if (scriptSrc.includes('*') || (scriptSrc.includes('data:') && !hasStrictDynamic)) {
      findings.push(
        this._finding({
          type: 'CSP Permits Wildcard or data: Script Sources',
          header: 'content-security-policy',
          confidence: 'Confirmed',
          cwe: 'CWE-693',
          owasp: 'A02:2025',
          description: 'Overly broad script sources allow loading scripts from arbitrary origins or data URIs.',
          evidence: `script-src/default-src: ${scriptSrc.join(' ').slice(0, 140)}`,
          severity: 'Medium',
          cvss: 5.4,
          remediation: 'Restrict script-src to explicit trusted origins or nonces.',
        })
      );
    } else if ((directives['default-src'] || []).includes('*')) {
      findings.push(
        this._finding({
          type: 'CSP Uses Overly Broad default-src Wildcard (*)',
          header: 'content-security-policy',
          confidence: 'Confirmed',
          cwe: 'CWE-693',
          owasp: 'A02:2025',
          description: 'CSP default-src is set to "*", allowing uncovered directives (e.g., connect-src, frame-src, img-src, media-src) to load from any origin.',
          evidence: `default-src: ${directives['default-src'].join(' ').slice(0, 140)}`,
          severity: 'Medium',
          cvss: 4.8,
          remediation: "Set default-src 'self' (or 'none') and explicitly allowlist only required origins per directive.",
        })
      );
    }
    if (!directives['object-src'] || (!directives['object-src'].includes("'none'") && !directives['default-src'])) {
      findings.push(
        this._finding({
          type: "CSP Missing object-src 'none'",
          header: 'content-security-policy',
          confidence: 'High',
          cwe: 'CWE-693',
          owasp: 'A02:2025',
          description: "CSP does not explicitly block legacy plugin objects via object-src 'none'.",
          severity: 'Low',
          cvss: 2.6,
          remediation: "Add object-src 'none' to your Content-Security-Policy.",
        })
      );
    }
    if (!directives['base-uri']) {
      findings.push(
        this._finding({
          type: 'CSP Missing base-uri Directive',
          header: 'content-security-policy',
          confidence: 'High',
          cwe: 'CWE-693',
          owasp: 'A02:2025',
          description: 'Without base-uri, injected <base> tags could hijack relative script URLs.',
          severity: 'Low',
          cvss: 2.6,
          remediation: "Add base-uri 'self' (or 'none') to your Content-Security-Policy.",
        })
      );
    }

    return { findings, hasFrameAncestors: Boolean(directives['frame-ancestors']) };
  }

  async checkHeaders() {
    const findings = [];
    const resp = await this._getHomeResponse();
    if (!resp || resp.status === 0) return { findings, headers_checked: 0 };

    const headers = this._normalizeHeaders(resp.headers);
    const isHttps = this.baseUrl.startsWith('https');

    // Deep CSP audit first so we know if frame-ancestors covers clickjacking
    const csp = headers['content-security-policy'] || '';
    let hasFrameAncestors = false;
    if (csp) {
      const cspAudit = this._auditCsp(csp);
      findings.push(...cspAudit.findings);
      hasFrameAncestors = cspAudit.hasFrameAncestors;
    }

    // Check HTTP -> HTTPS redirect posture when target is HTTP
    if (!isHttps) {
      const redirs = resp.redirect_chain || [];
      const first = redirs[0];
      const upgradesToHttps = first && String(first.location || '').toLowerCase().startsWith('https://');
      if (!upgradesToHttps) {
        findings.push(
          this._finding({
            type: 'Missing HTTP to HTTPS Redirect',
            header: 'Location',
            confidence: 'Confirmed',
            cwe: 'CWE-319',
            owasp: 'A04:2025',
            description: 'HTTP endpoint does not redirect clients to HTTPS, allowing cleartext traffic.',
            severity: 'High',
            cvss: 7.5,
            remediation: 'Configure a permanent HTTP 301/308 redirect from HTTP to HTTPS.',
          })
        );
      } else if (first && ![301, 308].includes(first.status)) {
        findings.push(
          this._finding({
            type: 'Non-Permanent HTTP to HTTPS Redirect',
            header: 'Location',
            confidence: 'Confirmed',
            cwe: 'CWE-319',
            owasp: 'A04:2025',
            description: `HTTP redirects to HTTPS using HTTP ${first.status} instead of permanent 301/308.`,
            severity: 'Low',
            cvss: 2.5,
            remediation: 'Use HTTP 301 or 308 for HTTP-to-HTTPS redirection.',
          })
        );
      }
    }

    const secHeaders = {
      'content-security-policy': {
        severity: 'High',
        cvss: 6.1,
        cwe: 'CWE-693',
        owasp: 'A02:2025',
        desc: 'Missing Content-Security-Policy — increases blast radius of script injection and data exfiltration.',
        remediation: "Deploy Content-Security-Policy starting with default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'.",
      },
      'x-content-type-options': {
        severity: 'Medium',
        cvss: 3.7,
        cwe: 'CWE-16',
        owasp: 'A02:2025',
        desc: 'Missing X-Content-Type-Options — browsers may MIME-sniff non-HTML responses as executable.',
        remediation: 'Add header: X-Content-Type-Options: nosniff',
      },
      'strict-transport-security': {
        severity: 'Medium',
        cvss: 5.9,
        cwe: 'CWE-319',
        owasp: 'A04:2025',
        desc: 'Missing HSTS — clients may downgrade initial connections to plain HTTP (SSL stripping risk).',
        remediation: 'Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      },
      'referrer-policy': {
        severity: 'Low',
        cvss: 2.6,
        cwe: 'CWE-200',
        owasp: 'A02:2025',
        desc: 'Missing Referrer-Policy — full URLs containing tokens or IDs may leak in Referer headers.',
        remediation: 'Add header: Referrer-Policy: strict-origin-when-cross-origin',
      },
      'permissions-policy': {
        severity: 'Low',
        cvss: 2.0,
        cwe: 'CWE-16',
        owasp: 'A02:2025',
        desc: 'Missing Permissions-Policy — browser APIs (camera, microphone, geolocation) are unrestricted.',
        remediation: 'Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()',
      },
      'cross-origin-opener-policy': {
        severity: 'Low',
        cvss: 2.0,
        cwe: 'CWE-346',
        owasp: 'A02:2025',
        desc: 'Missing Cross-Origin-Opener-Policy — window.opener isolation is not explicitly enforced.',
        remediation: 'Add header: Cross-Origin-Opener-Policy: same-origin',
      },
    };

    // Only flag missing X-Frame-Options if CSP frame-ancestors is also absent (eliminates false positives!)
    if (!headers['x-frame-options'] && !hasFrameAncestors) {
      findings.push(
        this._finding({
          type: 'Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)',
          header: 'x-frame-options',
          confidence: 'Confirmed',
          cwe: 'CWE-1021',
          owasp: 'A02:2025',
          description: 'Neither X-Frame-Options nor CSP frame-ancestors is set — pages may be embedded in hostile iframes.',
          severity: 'Medium',
          cvss: 4.3,
          remediation: "Set Content-Security-Policy: frame-ancestors 'self' (or 'none') and X-Frame-Options: SAMEORIGIN.",
        })
      );
    }

    for (const [header, info] of Object.entries(secHeaders)) {
      if (!headers[header]) {
        findings.push(
          this._finding({
            type: 'Missing Security Header',
            header,
            confidence: 'Confirmed',
            cwe: info.cwe,
            owasp: info.owasp,
            description: info.desc,
            severity: info.severity,
            cvss: info.cvss,
            remediation: info.remediation,
          })
        );
      }
    }

    // Deep HSTS directive audit
    const hsts = headers['strict-transport-security'] || '';
    if (hsts) {
      if (!isHttps) {
        findings.push(
          this._finding({
            type: 'HSTS Header Ignored Over Plain HTTP',
            header: 'strict-transport-security',
            confidence: 'Confirmed',
            cwe: 'CWE-319',
            owasp: 'A04:2025',
            description: 'RFC 6797 requires browsers to ignore Strict-Transport-Security headers sent over HTTP.',
            severity: 'Medium',
            cvss: 4.8,
            remediation: 'Send HSTS exclusively over HTTPS responses.',
          })
        );
      } else {
        const maxAgeM = hsts.match(/max-age=(\d+)/i);
        const maxAge = maxAgeM ? Number(maxAgeM[1]) : 0;
        if (maxAge < 15552000) {
          findings.push(
            this._finding({
              type: 'Short HSTS max-age',
              header: 'strict-transport-security',
              confidence: 'Confirmed',
              cwe: 'CWE-319',
              owasp: 'A04:2025',
              description: `HSTS max-age is ${maxAge}s (recommended: at least 31536000s / 1 year).`,
              severity: 'Low',
              cvss: 2.5,
              remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
            })
          );
        } else if (!hsts.toLowerCase().includes('includesubdomains')) {
          findings.push(
            this._finding({
              type: 'HSTS Missing includeSubDomains',
              header: 'strict-transport-security',
              confidence: 'Confirmed',
              cwe: 'CWE-319',
              owasp: 'A04:2025',
              description: 'HSTS is enabled without includeSubDomains, leaving subdomains vulnerable to downgrade attacks.',
              severity: 'Low',
              cvss: 2.2,
              remediation: 'Add includeSubDomains to Strict-Transport-Security once all subdomains support HTTPS.',
            })
          );
        }
      }
    }

    // Cache-Control audit on login/auth pages or sensitive paths
    const cacheCtrl = (headers['cache-control'] || '').toLowerCase();
    if (/login|signin|auth|account|admin/i.test(this.parsed.pathname) && !cacheCtrl.includes('no-store')) {
      findings.push(
        this._finding({
          type: 'Missing Cache-Control: no-store on Sensitive Page',
          header: 'cache-control',
          confidence: 'High',
          cwe: 'CWE-525',
          owasp: 'A02:2025',
          description: `Cache-Control (${cacheCtrl || 'absent'}) may allow shared proxies or browser history to cache sensitive content.`,
          severity: 'Low',
          cvss: 3.1,
          remediation: 'Set Cache-Control: no-store, private on authenticated and sensitive endpoints.',
        })
      );
    }

    // Server / platform banner disclosure
    for (const h of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']) {
      if (headers[h] && (/\d/.test(headers[h]) || h !== 'server')) {
        findings.push(
          this._finding({
            type: 'Information Disclosure via Header',
            header: h,
            confidence: 'Confirmed',
            cwe: 'CWE-200',
            owasp: 'A03:2025',
            description: `${h} discloses software/version details: ${headers[h]}`,
            severity: h === 'x-powered-by' && /\d/.test(headers[h]) ? 'Medium' : 'Low',
            cvss: h === 'x-powered-by' && /\d/.test(headers[h]) ? 4.3 : 2.0,
            remediation: `Remove or suppress version details from the ${h} response header.`,
          })
        );
      }
    }

    // Smart per-cookie security audit (session awareness + prefix rules)
    const rawCookies = resp.headers && resp.headers['set-cookie'];
    const cookieList = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
    const sessionNameRe = /(sess|sid|token|auth|jwt|login|user|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session)/i;

    for (const cookie of cookieList) {
      const lower = cookie.toLowerCase();
      const name = cookie.split('=')[0].trim() || 'cookie';
      const isSessionLike = sessionNameRe.test(name);
      const hasSecure = lower.includes('; secure') || /;\s*secure\s*(;|$)/.test(lower);
      const hasHttpOnly = /;\s*httponly\s*(;|$)/.test(lower);
      const hasSameSite = /;\s*samesite=/.test(lower);
      const isSameSiteNone = /;\s*samesite=none\b/.test(lower);
      const hasPathRoot = /;\s*path=\/\s*(;|$)/.test(lower);
      const hasDomain = /;\s*domain=/.test(lower);

      if (!hasHttpOnly && isSessionLike) {
        findings.push(
          this._finding({
            type: 'Session Cookie Missing HttpOnly Flag',
            header: `Set-Cookie (${name})`,
            confidence: 'Confirmed',
            cwe: 'CWE-1004',
            owasp: 'A07:2025',
            description: `Session cookie "${name}" is readable by client-side JavaScript (raises XSS session-theft risk).`,
            severity: 'Medium',
            cvss: 5.4,
            remediation: `Add HttpOnly to cookie "${name}".`,
          })
        );
      }
      if (!hasSecure) {
        findings.push(
          this._finding({
            type: isSessionLike ? 'Session Cookie Missing Secure Flag' : 'Cookie Missing Secure Flag',
            header: `Set-Cookie (${name})`,
            confidence: 'Confirmed',
            cwe: 'CWE-614',
            owasp: 'A04:2025',
            description: `Cookie "${name}" may be transmitted over unencrypted HTTP connections.`,
            severity: isSessionLike ? 'Medium' : 'Low',
            cvss: isSessionLike ? 5.3 : 2.6,
            remediation: `Add Secure flag to cookie "${name}".`,
          })
        );
      }
      if (!hasSameSite) {
        findings.push(
          this._finding({
            type: 'Cookie Missing SameSite Attribute',
            header: `Set-Cookie (${name})`,
            confidence: 'Confirmed',
            cwe: 'CWE-1275',
            owasp: 'A07:2025',
            description: `Cookie "${name}" does not explicitly declare a SameSite policy.`,
            severity: isSessionLike ? 'Medium' : 'Low',
            cvss: isSessionLike ? 4.3 : 2.0,
            remediation: `Set SameSite=Lax or SameSite=Strict on cookie "${name}".`,
          })
        );
      } else if (isSameSiteNone && !hasSecure) {
        findings.push(
          this._finding({
            type: 'Invalid SameSite=None Cookie Without Secure Flag',
            header: `Set-Cookie (${name})`,
            confidence: 'Confirmed',
            cwe: 'CWE-1275',
            owasp: 'A02:2025',
            description: `Cookie "${name}" sets SameSite=None without Secure; modern browsers reject this attribute.`,
            severity: 'Medium',
            cvss: 4.3,
            remediation: `Add Secure whenever using SameSite=None on cookie "${name}".`,
          })
        );
      }
      if (name.startsWith('__Host-') && (!hasSecure || !hasPathRoot || hasDomain)) {
        findings.push(
          this._finding({
            type: 'Invalid __Host- Cookie Prefix Configuration',
            header: `Set-Cookie (${name})`,
            confidence: 'Confirmed',
            cwe: 'CWE-614',
            owasp: 'A02:2025',
            description: `Cookie "${name}" uses __Host- prefix but violates requirements (must have Secure, Path=/, and no Domain).`,
            severity: 'Medium',
            cvss: 4.8,
            remediation: 'Ensure __Host- cookies include Secure, Path=/, and omit Domain.',
          })
        );
      }
    }

    // Expanded CORS audit (arbitrary origin, null origin, subdomain bypass)
    const corsTests = [
      { origin: 'https://cors-audit.example.invalid', label: 'Arbitrary Origin Reflection' },
      { origin: 'null', label: 'Null Origin Trust' },
      { origin: `https://${this.hostname}.cors-audit.invalid`, label: 'Prefix Domain Trust Bypass' },
      { origin: `https://evil${this.hostname}`, label: 'Suffix Domain Trust Bypass' },
    ];
    for (const ct of corsTests) {
      const corsResp = await this._req(this.baseUrl, {
        extraHeaders: { Origin: ct.origin },
        timeout: 3000,
      });
      if (!corsResp || !corsResp.headers) continue;
      const ch = this._normalizeHeaders(corsResp.headers);
      const acao = ch['access-control-allow-origin'] || '';
      const acac = (ch['access-control-allow-credentials'] || '').toLowerCase() === 'true';

      if (acao === ct.origin && acac) {
        findings.push(
          this._finding({
            type: `CORS ${ct.label} with Credentials`,
            header: 'Access-Control-Allow-Origin',
            confidence: 'Confirmed',
            cwe: 'CWE-942',
            owasp: 'A01:2025',
            description: `Server returned ACAO: ${acao} alongside Access-Control-Allow-Credentials: true for Origin: ${ct.origin}.`,
            severity: 'High',
            cvss: ct.origin === 'null' ? 7.1 : 7.5,
            remediation: 'Match Origin strictly against an explicit exact-host allowlist and include Vary: Origin.',
          })
        );
        break;
      } else if (acao === '*' && acac) {
        findings.push(
          this._finding({
            type: 'Insecure CORS Wildcard with Credentials',
            header: 'Access-Control-Allow-Origin',
            confidence: 'Confirmed',
            cwe: 'CWE-942',
            owasp: 'A01:2025',
            description: 'Wildcard Origin combined with Access-Control-Allow-Credentials: true.',
            severity: 'High',
            cvss: 7.1,
            remediation: 'Never pair Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
          })
        );
        break;
      }
    }

    // Risky HTTP methods check
    const optResp = await this._req(this.baseUrl, { method: 'OPTIONS', timeout: 3000 });
    if (optResp && optResp.headers) {
      const oh = this._normalizeHeaders(optResp.headers);
      const combined = `${oh.allow || ''} ${oh['access-control-allow-methods'] || ''}`.toUpperCase();
      const risky = ['TRACE', 'TRACK', 'PUT', 'DELETE', 'CONNECT'].filter((m) => new RegExp(`\\b${m}\\b`).test(combined));
      if (risky.length > 0) {
        const isTrace = risky.includes('TRACE') || risky.includes('TRACK');
        findings.push(
          this._finding({
            type: `Risky HTTP Method(s) Advertised (${risky.join(', ')})`,
            header: 'Allow',
            confidence: 'High',
            cwe: 'CWE-749',
            owasp: 'A02:2025',
            description: `OPTIONS response advertises potentially unsafe methods: ${risky.join(', ')}.`,
            severity: isTrace ? 'Low' : 'Medium',
            cvss: isTrace ? 3.1 : 4.3,
            remediation: 'Disable unnecessary HTTP methods (TRACE/TRACK/PUT/DELETE) on web endpoints that do not require them.',
          })
        );
      }
    }

    return { findings, headers_checked: Object.keys(secHeaders).length + 7 };
  }

  async checkSsl() {
    const findings = [];
    const info = {
      enabled: false,
      version: '',
      cipher: '',
      cert_valid: false,
      cert_issuer: '',
      cert_expiry: '',
      cert_subject: '',
      key_bits: null,
      san_count: 0,
      days_remaining: null,
      issues: [],
    };

    await new Promise((resolve) => {
      const sock = tls.connect(
        { host: this.hostname, port: 443, servername: this.hostname, timeout: 4500, rejectUnauthorized: true },
        () => {
          const cert = sock.getPeerCertificate();
          const cipher = sock.getCipher();
          info.enabled = true;
          info.version = sock.getProtocol() || 'Unknown';
          info.cipher = (cipher && cipher.name) || 'Unknown';
          info.cert_valid = sock.authorized;

          if (cert && Object.keys(cert).length > 0) {
            info.cert_subject = (cert.subject && cert.subject.CN) || '';
            info.cert_issuer = (cert.issuer && cert.issuer.O) || '';
            info.cert_expiry = cert.valid_to || '';
            info.key_bits = cert.bits || null;
            if (cert.subjectaltname) {
              info.san_count = cert.subjectaltname.split(',').length;
            }
            if (info.key_bits && info.key_bits < 2048) {
              findings.push(
                this._finding({
                  type: 'Weak TLS Certificate Key Size',
                  confidence: 'Confirmed',
                  cwe: 'CWE-326',
                  owasp: 'A04:2025',
                  description: `Certificate uses a ${info.key_bits}-bit key (minimum recommended: 2048-bit RSA or 256-bit ECDSA).`,
                  severity: 'High',
                  cvss: 6.5,
                  remediation: 'Re-issue certificate using at least 2048-bit RSA or P-256 ECDSA keys.',
                })
              );
            }
            if (cert.valid_to) {
              const expiryMs = Date.parse(cert.valid_to);
              if (!Number.isNaN(expiryMs)) {
                info.days_remaining = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
                if (info.days_remaining < 0) {
                  findings.push(
                    this._finding({
                      type: 'Expired TLS Certificate',
                      confidence: 'Confirmed',
                      cwe: 'CWE-295',
                      owasp: 'A04:2025',
                      description: `Certificate expired ${Math.abs(info.days_remaining)} days ago (${cert.valid_to}).`,
                      severity: 'Critical',
                      cvss: 7.5,
                      remediation: 'Renew and deploy a valid TLS certificate immediately.',
                    })
                  );
                } else if (info.days_remaining < 14) {
                  findings.push(
                    this._finding({
                      type: 'TLS Certificate Expiring Imminently',
                      confidence: 'Confirmed',
                      cwe: 'CWE-295',
                      owasp: 'A04:2025',
                      description: `Certificate expires in ${info.days_remaining} days (${cert.valid_to}).`,
                      severity: 'High',
                      cvss: 5.9,
                      remediation: 'Renew immediately and configure automated renewal (e.g., ACME/Certbot).',
                    })
                  );
                } else if (info.days_remaining < 30) {
                  findings.push(
                    this._finding({
                      type: 'TLS Certificate Expiring Soon',
                      confidence: 'Confirmed',
                      cwe: 'CWE-295',
                      owasp: 'A04:2025',
                      description: `Certificate expires in ${info.days_remaining} days (${cert.valid_to}).`,
                      severity: 'Medium',
                      cvss: 4.3,
                      remediation: 'Renew the TLS certificate before expiration and automate renewal.',
                    })
                  );
                }
              }
            }
          }

          if (['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'].includes(info.version)) {
            findings.push(
              this._finding({
                type: 'Weak TLS Protocol Version',
                confidence: 'Confirmed',
                cwe: 'CWE-327',
                owasp: 'A04:2025',
                description: `Deprecated protocol negotiated: ${info.version}.`,
                severity: 'High',
                cvss: 7.4,
                remediation: 'Disable SSL/TLS 1.0 and 1.1; enforce TLS 1.2 or TLS 1.3.',
              })
            );
          }

          if (/(RC4|3DES|DES-CBC|EXPORT|NULL|MD5)/i.test(info.cipher)) {
            findings.push(
              this._finding({
                type: 'Weak TLS Cipher Suite Negotiated',
                confidence: 'Confirmed',
                cwe: 'CWE-327',
                owasp: 'A04:2025',
                description: `Weak cipher suite negotiated: ${info.cipher}.`,
                severity: 'High',
                cvss: 7.4,
                remediation: 'Configure server to prefer AEAD ciphers with PFS (ECDHE + AES-GCM / ChaCha20-Poly1305).',
              })
            );
          } else if (info.version === 'TLSv1.2' && /_CBC_/i.test(info.cipher)) {
            findings.push(
              this._finding({
                type: 'Legacy CBC Cipher Negotiated on TLS 1.2',
                confidence: 'High',
                cwe: 'CWE-326',
                owasp: 'A04:2025',
                description: `CBC-mode cipher negotiated: ${info.cipher}. Modern AEAD suites (GCM/ChaCha20) are preferred.`,
                severity: 'Low',
                cvss: 3.1,
                remediation: 'Prioritize ECDHE-AES-GCM or ChaCha20-Poly1305 ciphers and enable TLS 1.3.',
              })
            );
          }

          sock.end();
          resolve();
        }
      );

      sock.on('error', (err) => {
        if (['DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID'].includes(err.code)) {
          info.cert_valid = false;
          findings.push(
            this._finding({
              type: 'Invalid or Untrusted TLS Certificate',
              confidence: 'Confirmed',
              cwe: 'CWE-295',
              owasp: 'A04:2025',
              description: `Certificate verification failed (${err.code}): ${err.message.slice(0, 110)}`,
              severity: 'High',
              cvss: 6.5,
              remediation: 'Install a valid, trusted CA-signed certificate matching the target hostname.',
            })
          );
        } else if (err.code === 'ECONNREFUSED') {
          findings.push(
            this._finding({
              type: 'HTTPS Not Available',
              confidence: 'Confirmed',
              cwe: 'CWE-319',
              owasp: 'A04:2025',
              description: 'Port 443 refused connection — HTTPS is not enabled.',
              severity: 'High',
              cvss: 7.5,
              remediation: 'Enable HTTPS with a valid TLS certificate and redirect HTTP to HTTPS.',
            })
          );
        } else {
          info.issues.push(err.message.slice(0, 100));
        }
        resolve();
      });

      sock.setTimeout(4500, () => {
        sock.destroy();
        info.issues.push('TLS connection timed out');
        resolve();
      });
    });

    return { info, findings };
  }

  // Client-side exposure, SRI, mixed content, masked secrets, outdated JS libs & exception traces
  async checkClientExposure() {
    const findings = [];
    const resp = await this._getHomeResponse();
    if (!resp || !resp.body) return { findings, checked: 0 };

    const body = resp.body;
    const isHttps = this.baseUrl.startsWith('https');

    // 1. Subresource Integrity (SRI) on external scripts & stylesheets
    const scriptTags = body.match(/<script[^>]+src=["']https?:\/\/[^"']+["'][^>]*>/gi) || [];
    const styleTags = body.match(/<link[^>]+rel=["'][^"']*stylesheet[^"']*["'][^>]+href=["']https?:\/\/[^"']+["'][^>]*>/gi) || [];
    const missingSriHosts = new Set();
    let sriMissingCount = 0;

    for (const tag of [...scriptTags, ...styleTags]) {
      const urlM = tag.match(/(?:src|href)=["'](https?:\/\/[^"']+)["']/i);
      if (!urlM) continue;
      try {
        const host = new URL(urlM[1]).hostname.toLowerCase();
        if (host === this.hostname) continue;
        if (!/integrity\s*=\s*["']sha(?:256|384|512)-/i.test(tag)) {
          sriMissingCount += 1;
          missingSriHosts.add(host);
        }
      } catch {
        // ignore invalid URL
      }
    }
    if (sriMissingCount > 0) {
      findings.push(
        this._finding({
          type: 'External Assets Missing Subresource Integrity (SRI)',
          url: this.baseUrl,
          confidence: 'Confirmed',
          cwe: 'CWE-829',
          owasp: 'A03:2025',
          description: `${sriMissingCount} third-party script/stylesheet tag(s) lack SRI hashes (${Array.from(missingSriHosts).slice(0, 5).join(', ')}).`,
          evidence: `Hosts without integrity attribute: ${Array.from(missingSriHosts).slice(0, 6).join(', ')}`,
          severity: 'Medium',
          cvss: 4.8,
          remediation: 'Add integrity="sha384-..." and crossorigin="anonymous" to external CDN assets, or self-host them.',
        })
      );
    }

    // 2. Mixed content on HTTPS pages
    if (isHttps) {
      const mixedActive = body.match(/<(?:script|iframe|link)[^>]+(?:src|href)=["']http:\/\/[^"']+["']/gi) || [];
      if (mixedActive.length > 0) {
        findings.push(
          this._finding({
            type: 'Active Mixed Content on HTTPS Page',
            url: this.baseUrl,
            confidence: 'Confirmed',
            cwe: 'CWE-319',
            owasp: 'A04:2025',
            description: `${mixedActive.length} active resource(s) (script/iframe/stylesheet) load over plain http:// from an HTTPS page.`,
            evidence: mixedActive.slice(0, 3).map((s) => s.slice(0, 90)).join(' | '),
            severity: 'High',
            cvss: 6.5,
            remediation: 'Switch all embedded scripts, stylesheets, and iframes to https:// URLs.',
          })
        );
      }
    }

    // 3. Insecure forms (action=http:// or password input over HTTP / autocomplete)
    let flaggedInsecurePwForm = false;
    for (const form of this._crawledForms) {
      const hasPassword = (form.inputs || []).some((i) => i.type === 'password');
      if (hasPassword && String(form.action || '').toLowerCase().startsWith('http://')) {
        findings.push(
          this._finding({
            type: 'Password Form Submits Over Unencrypted HTTP',
            url: form.source_url || this.baseUrl,
            confidence: 'Confirmed',
            cwe: 'CWE-319',
            owasp: 'A07:2025',
            description: `A form containing a password input submits credentials to ${form.action} over cleartext HTTP.`,
            severity: 'High',
            cvss: 7.4,
            remediation: 'Serve all login/registration pages and form actions exclusively over HTTPS.',
          })
        );
        flaggedInsecurePwForm = true;
        break;
      }
    }
    if (!flaggedInsecurePwForm) {
      const formBlocks = body.match(/<form\b[^>]*>[\s\S]*?<\/form>/gi) || [];
      for (const block of formBlocks) {
        if (!/<input\b[^>]*type=["']password["']/i.test(block)) continue;
        const actionM = block.match(/<form\b[^>]*action=["'](http:\/\/[^"']+)["']/i);
        if (actionM) {
          findings.push(
            this._finding({
              type: 'Password Form Submits Over Unencrypted HTTP',
              url: this.baseUrl,
              confidence: 'Confirmed',
              cwe: 'CWE-319',
              owasp: 'A07:2025',
              description: `A form containing a password input submits credentials to ${actionM[1]} over cleartext HTTP.`,
              severity: 'High',
              cvss: 7.4,
              remediation: 'Serve all login/registration pages and form actions exclusively over HTTPS.',
            })
          );
          break;
        }
      }
    }

    // 4. Outdated JS libraries (A03:2025 Supply Chain)
    const libs = this._detectLibraries(body);
    for (const lib of libs) {
      if (lib.outdated) {
        findings.push(
          this._finding({
            type: `Outdated Client Library Detected (${lib.name} ${lib.version})`,
            url: this.baseUrl,
            confidence: 'High',
            cwe: 'CWE-1104',
            owasp: 'A03:2025',
            description: `${lib.name} v${lib.version} is below the recommended baseline (${lib.min_safe}). ${lib.advisory}`,
            evidence: `Detected ${lib.name} ${lib.version} in HTML source.`,
            severity: lib.name === 'AngularJS' ? 'High' : 'Medium',
            cvss: lib.name === 'AngularJS' ? 6.5 : 5.3,
            remediation: `Upgrade ${lib.name} to >= ${lib.min_safe} (or migrate off EOL framework) and run automated SCA scanning.`,
          })
        );
      }
    }

    // 5. Inspect HTML + up to 3 same-origin JS bundles for leaked secrets / source maps
    let combinedSource = body;
    const sameOriginScripts = [];
    const sRegex = /<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']/gi;
    let sm;
    while ((sm = sRegex.exec(body)) !== null && sameOriginScripts.length < 3) {
      try {
        const abs = this._normalizeUrl(sm[1], this.baseUrl);
        if (this._isSameHost(abs) && !sameOriginScripts.includes(abs)) {
          sameOriginScripts.push(abs);
        }
      } catch {
        // ignore invalid script url
      }
    }
    let exposedSourceMaps = 0;
    for (const jsUrl of sameOriginScripts) {
      const jsResp = await this._req(jsUrl, { timeout: 3000 });
      if (jsResp && jsResp.body) {
        combinedSource += `\n${jsResp.body}`;
        if (/\/\/# sourceMappingURL=([^\s]+\.map)/i.test(jsResp.body)) {
          const mapM = jsResp.body.match(/\/\/# sourceMappingURL=([^\s]+\.map)/i);
          try {
            const mapUrl = this._normalizeUrl(mapM[1], jsUrl);
            if (this._isSameHost(mapUrl)) {
              const mapResp = await this._req(mapUrl, { timeout: 2500 });
              if (mapResp && mapResp.status === 200 && mapResp.body && mapResp.body.includes('"mappings"')) {
                exposedSourceMaps += 1;
              }
            }
          } catch {
            // ignore
          }
        }
      }
    }
    if (exposedSourceMaps > 0) {
      findings.push(
        this._finding({
          type: 'Public JavaScript Source Maps Exposed',
          url: this.baseUrl,
          confidence: 'Confirmed',
          cwe: 'CWE-540',
          owasp: 'A02:2025',
          description: `${exposedSourceMaps} production JS source map (.js.map) file(s) are publicly downloadable, revealing original source code and comments.`,
          severity: 'Low',
          cvss: 3.1,
          remediation: 'Exclude .map files from public production deployments or restrict access to error-tracking servers.',
        })
      );
    }

    // Secret / private-key leak scan (values are strictly masked before recording!)
    const secretRules = [
      { name: 'AWS Access Key ID', regex: /\b(AKIA[0-9A-Z]{16})\b/, severity: 'Critical', cvss: 9.1 },
      { name: 'Stripe Live Secret Key', regex: /\b(sk_live_[0-9a-zA-Z]{20,})\b/, severity: 'Critical', cvss: 9.1 },
      { name: 'GitHub Personal Access Token', regex: /\b((?:ghp|github_pat)_[0-9a-zA-Z_]{20,})\b/, severity: 'Critical', cvss: 9.0 },
      { name: 'Slack API Token', regex: /\b(xox[baprs]-[0-9a-zA-Z-]{16,})\b/, severity: 'High', cvss: 8.2 },
      { name: 'Private Key Material', regex: /(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/, severity: 'Critical', cvss: 9.4 },
      { name: 'Google API Key (Review Restrictions)', regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/, severity: 'Medium', cvss: 5.3 },
    ];
    for (const rule of secretRules) {
      const m = combinedSource.match(rule.regex);
      if (m && m[1]) {
        findings.push(
          this._finding({
            type: `Potential Client-Side Secret Exposure: ${rule.name}`,
            url: this.baseUrl,
            confidence: rule.name.includes('Google') ? 'Medium' : 'High',
            cwe: 'CWE-798',
            owasp: 'A04:2025',
            description: `${rule.name} pattern detected in public client-side response (value masked).`,
            evidence: `Matched masked token: ${maskSecret(m[1])}`,
            severity: rule.severity,
            cvss: rule.cvss,
            remediation: 'Revoke and rotate the credential immediately; move secrets to server-side environment variables and restrict browser keys by referrer/API.',
          })
        );
      }
    }

    // 6. Unhandled stack-trace / exception disclosure (A10:2025)
    const exceptionPatterns = [
      { label: 'Python traceback', regex: /traceback \(most recent call last\)/i },
      { label: 'Java stack trace', regex: /exception in thread|java\.lang\.[a-z]+exception/i },
      { label: 'Node.js stack trace', regex: /(?:at (?:Object\.<anonymous>|Module\._compile|processTicksAndRejections)|(?:TypeError|ReferenceError|SyntaxError|RangeError|Error):[^\n]{0,120}\n\s+at\s+\S+\s+\([^)]+:\d+:\d+\))/i },
      { label: 'PHP fatal/warning error', regex: /(?:fatal error|parse error|warning):\s+.* on line \d+/i },
      { label: '.NET exception trace', regex: /system\.[a-z.]+exception:|server error in '\/' application/i },
      { label: 'Uncaught exception', regex: /uncaught exception|stack trace:/i },
    ];
    for (const pat of exceptionPatterns) {
      if (pat.regex.test(body)) {
        findings.push(
          this._finding({
            type: `Unhandled Exception / Stack Trace Exposure (${pat.label})`,
            url: this.baseUrl,
            confidence: 'Confirmed',
            cwe: 'CWE-209',
            owasp: 'A10:2025',
            description: `Application response discloses internal exception details (${pat.label}).`,
            severity: 'High',
            cvss: 6.5,
            remediation: 'Disable debug mode in production, return generic error pages, and capture detailed traces strictly in server-side logs.',
          })
        );
        break;
      }
    }

    return {
      findings,
      checked: 1 + sameOriginScripts.length,
      sri_missing: sriMissingCount,
      source_maps_exposed: exposedSourceMaps,
    };
  }

  // DNS & email domain security audit (SPF, DMARC, CAA)
  async checkDnsSecurity() {
    const findings = [];
    const baseDomain = this._baseDomain();
    const info = { spf: null, dmarc: null, caa: [], mx_count: 0 };
    if (!baseDomain) return { info, findings, skipped: true };

    try {
      const mx = await dns.resolveMx(baseDomain);
      info.mx_count = mx.length;
    } catch {
      info.mx_count = 0;
    }

    try {
      const txtRecords = await dns.resolveTxt(baseDomain);
      const flat = txtRecords.map((r) => r.join(''));
      info.spf = flat.find((t) => /^v=spf1\b/i.test(t.trim())) || null;
      if (!info.spf && info.mx_count > 0) {
        findings.push(
          this._finding({
            type: 'Missing SPF DNS Record',
            confidence: 'Confirmed',
            cwe: 'CWE-290',
            owasp: 'A02:2025',
            description: `Domain ${baseDomain} publishes MX mail records without an SPF (v=spf1) TXT record, easing email spoofing.`,
            severity: 'Low',
            cvss: 3.1,
            remediation: 'Publish a valid SPF TXT record specifying authorized outbound mail servers and ending with -all or ~all.',
          })
        );
      } else if (info.spf && /\+all\b/i.test(info.spf)) {
        findings.push(
          this._finding({
            type: 'Overly Permissive SPF Record (+all)',
            confidence: 'Confirmed',
            cwe: 'CWE-290',
            owasp: 'A02:2025',
            description: `SPF record allows any sender (+all): ${info.spf.slice(0, 120)}`,
            severity: 'Medium',
            cvss: 5.3,
            remediation: 'Replace +all with -all (hard fail) or ~all (soft fail).',
          })
        );
      }
    } catch {
      // DNS lookup unavailable
    }

    try {
      const dmarcRecords = await dns.resolveTxt(`_dmarc.${baseDomain}`);
      const flat = dmarcRecords.map((r) => r.join(''));
      info.dmarc = flat.find((t) => /^v=DMARC1\b/i.test(t.trim())) || null;
      if (info.dmarc && /\bp=none\b/i.test(info.dmarc)) {
        findings.push(
          this._finding({
            type: 'DMARC Policy Set to Monitoring Only (p=none)',
            confidence: 'Confirmed',
            cwe: 'CWE-290',
            owasp: 'A02:2025',
            description: `DMARC record (${info.dmarc.slice(0, 120)}) does not enforce quarantine or reject on spoofed email.`,
            severity: 'Low',
            cvss: 2.6,
            remediation: 'Progress DMARC policy from p=none to p=quarantine or p=reject once legitimate senders are aligned.',
          })
        );
      }
    } catch {
      if (info.mx_count > 0) {
        findings.push(
          this._finding({
            type: 'Missing DMARC DNS Record',
            confidence: 'Confirmed',
            cwe: 'CWE-290',
            owasp: 'A02:2025',
            description: `No _dmarc.${baseDomain} record found; domain lacks DMARC spoofing protection policy.`,
            severity: 'Low',
            cvss: 3.1,
            remediation: 'Publish a _dmarc TXT record (e.g., v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain).',
          })
        );
      }
    }

    if (typeof dns.resolveCaa === 'function') {
      let caaLookupConfirmed = false;
      try {
        const caa = await dns.resolveCaa(baseDomain);
        info.caa = caa || [];
        caaLookupConfirmed = true;
      } catch (err) {
        info.caa = [];
        if (err && (err.code === 'ENODATA' || err.code === 'ENOTFOUND')) {
          caaLookupConfirmed = true;
        }
      }
      if (caaLookupConfirmed && info.caa.length === 0) {
        findings.push(
          this._finding({
            type: 'Missing DNS CAA Record',
            confidence: 'High',
            cwe: 'CWE-295',
            owasp: 'A04:2025',
            description: `Domain ${baseDomain} has no CAA records restricting which Certificate Authorities may issue TLS certificates.`,
            severity: 'Low',
            cvss: 2.0,
            remediation: 'Publish DNS CAA records specifying your authorized Certificate Authority (e.g., 0 issue "letsencrypt.org").',
          })
        );
      }
    }

    return { info, findings, skipped: false };
  }

  async discoverApiEndpoints() {
    const found = [];
    const checked = [];
    const baseline = await this._getSoft404Baseline();
    const patterns = Array.from(
      new Set([
        ...this.API_PATTERNS,
        ...this._crawledUrls.filter((u) => ['/api/', '/v1/', '/v2/', '/rest/', '/graphql'].some((kw) => u.includes(kw))).slice(0, 8),
      ])
    );

    const checkOne = async (pattern) => {
      const url = pattern.startsWith('http') ? pattern : `${this.baseUrl}${pattern}`;
      checked.push(url);
      const resp = await this._req(url, { timeout: 3000 });
      if (!resp || resp.status === 0 || resp.status === 404 || resp.status === 410) return;

      // Reject soft-404 HTML catch-all clones for API paths
      if (this._isSoft404Match(resp, baseline)) return;

      const body = resp.body || '';
      const ct = String((resp.headers && resp.headers['content-type']) || '').toLowerCase();
      if (isHtmlLike(body, ct) && resp.status === 200 && !pattern.includes('swagger-ui')) {
        return; // skip SPA HTML fallbacks posing as JSON APIs
      }

      let isJson = ct.includes('application/json');
      if (!isJson) {
        try {
          JSON.parse(body);
          isJson = true;
        } catch {
          isJson = false;
        }
      }

      const entry = { url, status: resp.status, is_json: isJson, size: body.length, note: '' };
      if (resp.status === 200 && isJson) {
        if (/openapi|swagger/i.test(pattern) && /"(?:openapi|swagger)"/i.test(body)) {
          entry.note = 'Public OpenAPI/Swagger specification exposed';
          entry.severity = 'Low';
        } else if (/actuator\/env/i.test(pattern)) {
          entry.note = 'Spring Boot Actuator env exposed (review secrets immediately)';
          entry.severity = 'High';
        } else {
          entry.note = 'Accessible JSON endpoint without auth — verify data exposure';
          entry.severity = 'Medium';
        }
      } else if (resp.status === 200) {
        entry.note = 'Accessible without authentication';
      } else if ([401, 403].includes(resp.status)) {
        entry.note = `Protected (${resp.status})`;
      } else {
        entry.note = `Status: ${resp.status}`;
      }
      found.push(entry);
    };

    const batchSize = 6;
    for (let i = 0; i < patterns.length; i += batchSize) {
      await Promise.all(patterns.slice(i, i + batchSize).map(checkOne));
    }

    return { found, checked: checked.length };
  }

  async checkOwasp(allResults = {}) {
    const tech = allResults.tech || {};
    const headersFindings = (allResults.headers && allResults.headers.findings) || [];
    const exposureFindings = (allResults.exposure && allResults.exposure.findings) || [];
    const dnsFindings = (allResults.dns && allResults.dns.findings) || [];
    const sslInfo = (allResults.ssl && allResults.ssl.info) || {};
    const sslFindings = (allResults.ssl && allResults.ssl.findings) || [];
    const xssFindings = (allResults.xss && allResults.xss.findings) || [];
    const sqliFindings = (allResults.sqli && allResults.sqli.findings) || [];
    const idorFindings = (allResults.idor && allResults.idor.findings) || [];
    const csrfFindings = (allResults.csrf && allResults.csrf.findings) || [];
    const lfiFindings = (allResults.lfi && allResults.lfi.findings) || [];
    const openRedirectFindings = (allResults.open_redirect && allResults.open_redirect.findings) || [];
    const dirsFound = (allResults.dirs && allResults.dirs.found) || [];
    const apiFound = (allResults.api && allResults.api.found) || [];

    const sensitiveDirs = dirsFound.filter((d) => d.critical);
    const dirListings = dirsFound.filter((d) => d.directory_listing);
    const serverErrorDirs = dirsFound.filter((d) => d.status >= 500);
    const exposedLogs = dirsFound.filter(
      (d) => d.status === 200 && /(\.log$|\/logs?(\/|$)|error_log|debug\.log)/i.test(String(d.path || ''))
    );
    const isHttps = this.baseUrl.startsWith('https');

    const corsFindings = headersFindings.filter((f) => f.owasp === 'A01:2025' || /cors/i.test(String(f.type || '')));
    const a02Headers = headersFindings.filter((f) => f.owasp === 'A02:2025' || (!f.owasp && !String(f.header || '').startsWith('Set-Cookie')));
    const a04Headers = headersFindings.filter((f) => f.owasp === 'A04:2025');
    const a07Headers = headersFindings.filter((f) => f.owasp === 'A07:2025' || String(f.header || '').startsWith('Set-Cookie'));
    const a03Exposure = exposureFindings.filter((f) => f.owasp === 'A03:2025');
    const a04Exposure = exposureFindings.filter((f) => f.owasp === 'A04:2025');
    const a07Exposure = exposureFindings.filter((f) => f.owasp === 'A07:2025');
    const a10Exposure = exposureFindings.filter((f) => f.owasp === 'A10:2025');
    const sriFinding = a03Exposure.find((f) => /SRI/i.test(String(f.type || '')));

    const ssrfParamNames = ['url', 'uri', 'redirect', 'next', 'dest', 'callback', 'webhook', 'fetch', 'proxy', 'target'];
    const ssrfCandidateParams = [];
    for (const [pageUrl, params] of Object.entries(this._crawledParams || {})) {
      for (const param of params || []) {
        if (ssrfParamNames.some((name) => String(param).toLowerCase().includes(name))) {
          ssrfCandidateParams.push(`${param} (${pageUrl})`);
        }
      }
    }

    const a01Issues = [];
    if (sensitiveDirs.length) a01Issues.push(`${sensitiveDirs.length} confirmed sensitive path(s)`);
    if (idorFindings.length) a01Issues.push(`${idorFindings.length} IDOR review item(s)`);
    if (corsFindings.length) a01Issues.push(`${corsFindings.length} CORS issue(s)`);
    if (openRedirectFindings.length) a01Issues.push(`${openRedirectFindings.length} open redirect(s)`);
    if (ssrfCandidateParams.length) a01Issues.push(`${ssrfCandidateParams.length} URL/SSRF parameter(s) to validate`);

    const a02Issues = [];
    if (a02Headers.length) a02Issues.push(`${a02Headers.length} header/CSP/method finding(s)`);
    if (dirListings.length) a02Issues.push(`${dirListings.length} directory listing(s)`);
    if (sensitiveDirs.length) a02Issues.push(`${sensitiveDirs.length} exposed config/backup file(s)`);
    if (dnsFindings.filter((f) => f.owasp === 'A02:2025').length) {
      a02Issues.push(`${dnsFindings.filter((f) => f.owasp === 'A02:2025').length} DNS/email finding(s)`);
    }

    const disclosedComponents = [];
    if (tech.server && tech.server !== 'Unknown') disclosedComponents.push(tech.server);
    if (tech.powered_by) disclosedComponents.push(tech.powered_by);
    if (tech.cms) disclosedComponents.push(tech.cms);
    const outdatedLibs = (tech.libraries || []).filter((l) => l.outdated);

    const a03Issues = [];
    if (disclosedComponents.length) a03Issues.push(`Disclosed: ${disclosedComponents.join(' / ')}`);
    if (outdatedLibs.length) a03Issues.push(`${outdatedLibs.length} outdated JS library(ies)`);
    if (sriFinding) a03Issues.push('External CDN assets missing SRI');

    const a04Issues = [];
    if (!isHttps) a04Issues.push('HTTP scheme used (cleartext transport)');
    if (sslFindings.length) a04Issues.push(`${sslFindings.length} TLS finding(s)`);
    if (a04Headers.length) a04Issues.push(`${a04Headers.length} HSTS/Secure-cookie finding(s)`);
    if (a04Exposure.length) a04Issues.push(`${a04Exposure.length} mixed-content/secret finding(s)`);
    if (dnsFindings.filter((f) => f.owasp === 'A04:2025').length) a04Issues.push('Missing DNS CAA record');

    const a09Issues = [];
    if (exposedLogs.length) a09Issues.push(`${exposedLogs.length} exposed log file(s)`);
    if (sqliFindings.length) a09Issues.push('Verbose DB error leakage detected');

    const a10Issues = [];
    if (a10Exposure.length) a10Issues.push(`${a10Exposure.length} stack/exception trace(s) exposed`);
    if (serverErrorDirs.length) a10Issues.push(`${serverErrorDirs.length} endpoint(s) returned HTTP 5xx`);
    if (sqliFindings.length) a10Issues.push(`${sqliFindings.length} unhandled DB error response(s)`);

    const findings = [
      {
        category: 'A01:2025 — Broken Access Control',
        checks: ['IDOR parameter hygiene', 'Sensitive path verification', 'CORS policy (arbitrary/null/subdomain)', 'Open redirects', 'SSRF URL-parameter review'],
        status: a01Issues.length ? a01Issues.join(', ') : 'No obvious access control or SSRF indicators detected',
        severity: sensitiveDirs.length || corsFindings.length ? 'High' : openRedirectFindings.length ? 'Medium' : idorFindings.length || ssrfCandidateParams.length ? 'Medium' : 'Low',
        cvss: sensitiveDirs.length ? 7.5 : corsFindings.length ? 7.5 : openRedirectFindings.length ? 6.1 : idorFindings.length ? 5.3 : ssrfCandidateParams.length ? 4.2 : 1.5,
      },
      {
        category: 'A02:2025 — Security Misconfiguration',
        checks: ['Directive-level CSP', 'Security headers & COOP', 'HTTP methods', 'Directory listing', 'Exposed configs & source maps', 'DNS SPF/DMARC'],
        status: a02Issues.length ? a02Issues.join(', ') : 'Baseline configuration headers look solid',
        severity: sensitiveDirs.length || a02Headers.some((f) => f.severity === 'High') ? 'High' : a02Issues.length ? 'Medium' : 'Low',
        cvss: sensitiveDirs.length ? 7.5 : a02Headers.some((f) => f.severity === 'High') ? 6.1 : a02Issues.length ? 5.0 : 1.0,
      },
      {
        category: 'A03:2025 — Software Supply Chain Failures',
        checks: ['Server & framework disclosure', 'Outdated JS library detection', 'Third-party script/style SRI'],
        status: a03Issues.length ? a03Issues.join('; ') : 'No outdated libraries, disclosures, or missing SRI detected',
        severity: outdatedLibs.some((l) => l.name === 'AngularJS') ? 'High' : outdatedLibs.length || sriFinding || tech.powered_by ? 'Medium' : 'Low',
        cvss: outdatedLibs.some((l) => l.name === 'AngularJS') ? 6.5 : outdatedLibs.length ? 5.3 : sriFinding ? 4.8 : tech.powered_by ? 4.3 : 1.5,
      },
      {
        category: 'A04:2025 — Cryptographic Failures',
        checks: ['HTTPS enforcement', 'TLS protocol, cipher & key bits', 'HSTS directives', 'Mixed content', 'Secret exposure', 'DNS CAA'],
        status: a04Issues.length ? a04Issues.join(', ') : `HTTPS active (${sslInfo.version || 'TLS'} / ${sslInfo.cipher || 'AEAD'})`,
        severity: a04Exposure.some((f) => f.severity === 'Critical') ? 'Critical' : !isHttps || sslFindings.some((f) => f.severity === 'Critical' || f.severity === 'High') || a04Exposure.some((f) => f.severity === 'High') ? 'High' : a04Issues.length ? 'Medium' : 'Low',
        cvss: a04Exposure.some((f) => f.severity === 'Critical') ? 9.1 : !isHttps ? 7.5 : sslFindings.some((f) => f.severity === 'Critical' || f.severity === 'High') ? 7.0 : a04Issues.length ? 4.8 : 1.0,
      },
      {
        category: 'A05:2025 — Injection',
        checks: ['Context-aware output reflection audit', 'Baseline-compared DB error leakage', 'DOM sink/source review'],
        status: xssFindings.length || sqliFindings.length || lfiFindings.length
          ? `${xssFindings.length} reflection/DOM, ${sqliFindings.length} DB error, ${lfiFindings.length} path finding(s)`
          : 'No injection indicators detected',
        severity: sqliFindings.length || xssFindings.some((f) => f.severity === 'Critical' || f.severity === 'High') ? 'High' : xssFindings.length || lfiFindings.length ? 'Medium' : 'Low',
        cvss: sqliFindings.length ? 8.6 : xssFindings.some((f) => f.severity === 'Critical') ? 8.2 : xssFindings.some((f) => f.severity === 'High') ? 7.4 : xssFindings.length || lfiFindings.length ? 5.3 : 1.0,
      },
      {
        category: 'A06:2025 — Insecure Design',
        checks: ['Anti-CSRF token presence', 'API surface exposure', 'Security controls baseline'],
        status: csrfFindings.length
          ? `${csrfFindings.length} POST form(s) missing CSRF token${apiFound.length ? `; ${apiFound.length} API endpoint(s) found` : ''}`
          : `Forms checked; review business logic controls${apiFound.length ? ` (${apiFound.length} API endpoint(s) found)` : ''}`,
        severity: csrfFindings.length ? 'Medium' : 'Low',
        cvss: csrfFindings.length ? 5.4 : 2.0,
      },
      {
        category: 'A07:2025 — Authentication Failures',
        checks: ['Session cookie flags (HttpOnly/Secure/SameSite)', 'Cleartext password form checks'],
        status: a07Exposure.length
          ? `${a07Exposure.length} password-form transport issue(s)`
          : a07Headers.length
            ? `${a07Headers.length} session cookie hardening finding(s)`
            : 'Session cookie flags and auth forms checked',
        severity: a07Exposure.length ? 'High' : a07Headers.length ? 'Medium' : 'Low',
        cvss: a07Exposure.length ? 7.4 : a07Headers.length ? 5.4 : 1.5,
      },
      {
        category: 'A08:2025 — Software or Data Integrity Failures',
        checks: ['Subresource Integrity (SRI) on external scripts & stylesheets'],
        status: sriFinding ? sriFinding.description : 'No external scripts or stylesheets missing SRI detected',
        severity: sriFinding ? 'Medium' : 'Low',
        cvss: sriFinding ? 4.8 : 1.5,
      },
      {
        category: 'A09:2025 — Security Logging and Alerting Failures',
        checks: ['Exposed log file verification', 'Verbose DB/error leakage'],
        status: a09Issues.length ? a09Issues.join(', ') : 'No exposed log files or verbose error leakage detected',
        severity: exposedLogs.length || sqliFindings.length ? 'Medium' : 'Low',
        cvss: exposedLogs.length ? 5.8 : sqliFindings.length ? 5.3 : 1.5,
      },
      {
        category: 'A10:2025 — Mishandling of Exceptional Conditions',
        checks: ['Stack-trace disclosure', 'Unhandled HTTP 5xx responses', 'Database exception leaks'],
        status: a10Issues.length ? a10Issues.join(', ') : 'No unhandled exceptions or stack traces detected',
        severity: a10Exposure.length || sqliFindings.length ? 'High' : serverErrorDirs.length ? 'Medium' : 'Low',
        cvss: a10Exposure.length ? 6.5 : sqliFindings.length ? 6.1 : serverErrorDirs.length ? 5.0 : 1.0,
      },
    ];

    return { findings };
  }

  // ── Phase 4: Analysis ─────────────────────────────────────────────────────

  analyzeVulnerabilities(allResults) {
    const allVulns = [];
    const severityOrder = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
    const confOrder = { Confirmed: 0, High: 1, Medium: 2, Low: 3 };

    const sources = ['xss', 'sqli', 'lfi', 'idor', 'headers', 'ssl', 'csrf', 'open_redirect', 'exposure', 'dns'];
    for (const k of sources) {
      const src = allResults[k];
      if (src && Array.isArray(src.findings)) {
        for (const f of src.findings) {
          if (f.severity && f.severity !== 'Info') {
            allVulns.push(f);
          }
        }
      }
    }

    // Surface confirmed critical discovered sensitive paths (e.g., .env, .git/HEAD, phpinfo.php) as first-class findings
    const dirsFound = (allResults.dirs && allResults.dirs.found) || [];
    for (const d of dirsFound) {
      if (d.critical) {
        allVulns.push(
          this._finding({
            type: 'Confirmed Sensitive File/Path Exposed',
            url: d.url,
            confidence: 'Confirmed',
            cwe: 'CWE-538',
            owasp: 'A02:2025',
            description: d.note || `Sensitive resource "${d.path}" is publicly accessible (HTTP ${d.status}).`,
            evidence: `HTTP ${d.status} (${d.size} bytes) at ${d.url}`,
            severity: /\.(?:env|sql|htpasswd)|\.git/i.test(d.path) ? 'Critical' : 'High',
            cvss: /\.(?:env|sql|htpasswd)|\.git/i.test(d.path) ? 9.1 : 7.5,
            remediation: 'Remove the file from web root immediately, block access at the web server, and rotate any exposed credentials.',
          })
        );
      } else if (d.directory_listing) {
        allVulns.push(
          this._finding({
            type: 'Directory Listing Enabled',
            url: d.url,
            confidence: 'Confirmed',
            cwe: 'CWE-548',
            owasp: 'A02:2025',
            description: `Web server exposes directory index at ${d.url}.`,
            evidence: `HTTP ${d.status} containing directory index listing.`,
            severity: 'Medium',
            cvss: 5.3,
            remediation: 'Disable autoindex / directory listing in web server configuration.',
          })
        );
      }
    }

    const seen = new Set();
    const deduped = [];
    for (const v of allVulns) {
      const key = `${v.url || ''}::${v.parameter || ''}::${v.type || ''}::${v.header || ''}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(v);
      }
    }

    deduped.sort((a, b) => {
      const sevDiff = (severityOrder[a.severity] ?? 5) - (severityOrder[b.severity] ?? 5);
      if (sevDiff !== 0) return sevDiff;
      const cvssDiff = (Number(b.cvss) || 0) - (Number(a.cvss) || 0);
      if (cvssDiff !== 0) return cvssDiff;
      return (confOrder[a.confidence] ?? 4) - (confOrder[b.confidence] ?? 4);
    });

    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    for (const v of deduped) {
      const sev = v.severity || 'Info';
      counts[sev] = (counts[sev] || 0) + 1;
    }

    const score = counts.Critical * 10 + counts.High * 7 + counts.Medium * 4 + counts.Low * 1;
    const risk =
      counts.Critical > 0
        ? 'Critical'
        : counts.High > 0
          ? 'High'
          : counts.Medium > 0
            ? 'Medium'
            : 'Low';

    return {
      vulnerabilities: deduped,
      severity_counts: counts,
      risk_score: score,
      overall_risk: risk,
      poc_examples: [],
      remediation_priority: deduped.slice(0, 10),
    };
  }
}

module.exports = { VAPTScanner, validateTargetUrl, isPrivateOrReservedIp };
