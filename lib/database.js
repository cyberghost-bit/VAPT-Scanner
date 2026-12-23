const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');

class Database {
  constructor() {
    this.users = new Map();
    this.scans = new Map();
    this.failedLogins = new Map();
    this.nextUserId = 1;
    this.initialized = false;
  }

  initDb() {
    if (this.initialized) return;
    this.initialized = true;

    const envUsername = String(process.env.ADMIN_USERNAME || '').trim();
    const envPassword = String(process.env.ADMIN_PASSWORD || '');
    const envEmail = String(process.env.ADMIN_EMAIL || 'admin@vapt.local').trim();

    if (envUsername && envPassword) {
      const adminHash = bcrypt.hashSync(envPassword, 10);
      const admin = {
        id: this.nextUserId++,
        username: envUsername,
        email: envEmail,
        password: adminHash,
        role: 'admin',
        created_at: new Date().toISOString().replace('T', ' ').slice(0, 19),
      };
      this.users.set(admin.id, admin);
      this._seedSampleReport(admin.id);
    } else {
      // No hardcoded credentials: the first user registered becomes admin
      // and receives access to the bundled sample assessment report.
      this._sampleReportPending = true;
    }
  }

  _seedSampleReport(userId) {
    const sampleId = '63e79729-86da-4bc1-88af-9d253586addc';
    const reportPath = path.join(process.cwd(), 'static', 'reports', `${sampleId}.json`);
    if (!fs.existsSync(reportPath) || this.scans.has(sampleId)) return;

    try {
      const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
      const meta = raw.report_metadata || {};
      const findings = raw.findings || {};
      const recon = findings.reconnaissance || {};
      const en = findings.enumeration || {};
      const vulns = findings.vulnerabilities || {};
      const analysis = findings.analysis || {};
      const counts = analysis.severity_counts || {};

      const results = {
        tech: recon.technologies || {},
        crawl: recon.crawl || {},
        subdomains: recon.subdomains || {},
        dirs: recon.directories || {},
        ports: en.ports || {},
        services: en.services || {},
        os: en.os_detection || {},
        xss: vulns.xss || { findings: [] },
        sqli: vulns.sqli || { findings: [] },
        lfi: vulns.lfi || { findings: [] },
        idor: vulns.idor || { findings: [] },
        csrf: vulns.csrf || { findings: [] },
        open_redirect: vulns.open_redirect || { findings: [] },
        headers: vulns.headers || { findings: [] },
        ssl: vulns.ssl_tls || { info: {}, findings: [] },
        api: vulns.api_endpoints || { found: [], checked: 0 },
        owasp: vulns.owasp || { findings: [] },
        analysis,
        reports: {
          pdf: path.join('static', 'reports', `${sampleId}.pdf`),
          json: path.join('static', 'reports', `${sampleId}.json`),
        },
      };

      this.scans.set(sampleId, {
        id: sampleId,
        user_id: userId,
        target: meta.target || '192.168.0.122',
        scan_type: 'full',
        status: 'completed',
        results: JSON.stringify(results),
        critical_count: counts.Critical || 0,
        high_count: counts.High || 0,
        medium_count: counts.Medium || 0,
        low_count: counts.Low || 0,
        created_at: meta.generated_at || new Date().toISOString().replace('T', ' ').slice(0, 19),
        updated_at: meta.generated_at || new Date().toISOString().replace('T', ' ').slice(0, 19),
      });
    } catch (err) {
      console.warn('Could not load sample report:', err.message);
    }
  }

  hasAnyUser() {
    return this.users.size > 0;
  }

  getUserByUsername(username) {
    const normalized = String(username || '').toLowerCase();
    for (const user of this.users.values()) {
      if (user.username.toLowerCase() === normalized) return { ...user };
    }
    return null;
  }

  getUserByEmail(email) {
    const normalized = String(email || '').toLowerCase();
    for (const user of this.users.values()) {
      if (user.email.toLowerCase() === normalized) return { ...user };
    }
    return null;
  }

  createUser(username, email, passwordHash) {
    const isFirst = this.users.size === 0;
    const user = {
      id: this.nextUserId++,
      username,
      email,
      password: passwordHash,
      role: isFirst ? 'admin' : 'user',
      created_at: new Date().toISOString().replace('T', ' ').slice(0, 19),
    };
    this.users.set(user.id, user);
    if (isFirst && this._sampleReportPending) {
      this._sampleReportPending = false;
      this._seedSampleReport(user.id);
    }
    return { ...user };
  }

  // Account lockout tracking (5 failures => 15-minute cooldown)
  isLockedOut(username) {
    const key = String(username || '').toLowerCase();
    const record = this.failedLogins.get(key);
    if (!record) return false;
    if (record.lockedUntil && Date.now() < record.lockedUntil) {
      return true;
    }
    if (record.lockedUntil && Date.now() >= record.lockedUntil) {
      this.failedLogins.delete(key);
    }
    return false;
  }

  recordLoginFailure(username) {
    const key = String(username || '').toLowerCase();
    const now = Date.now();
    const record = this.failedLogins.get(key) || { count: 0, firstAt: now, lockedUntil: 0 };
    if (now - record.firstAt > 15 * 60 * 1000) {
      record.count = 0;
      record.firstAt = now;
    }
    record.count += 1;
    if (record.count >= 5) {
      record.lockedUntil = now + 15 * 60 * 1000;
    }
    this.failedLogins.set(key, record);
  }

  clearLoginFailures(username) {
    this.failedLogins.delete(String(username || '').toLowerCase());
  }

  createScan(scanId, userId, target, scanType = 'full') {
    const now = new Date().toISOString().replace('T', ' ').slice(0, 19);
    const scan = {
      id: scanId,
      user_id: userId,
      target,
      scan_type: scanType,
      status: 'running',
      results: null,
      critical_count: 0,
      high_count: 0,
      medium_count: 0,
      low_count: 0,
      created_at: now,
      updated_at: now,
    };
    this.scans.set(scanId, scan);
    return { ...scan };
  }

  updateScan(scanId, status, resultsJson, critical = 0, high = 0, medium = 0, low = 0) {
    const scan = this.scans.get(scanId);
    if (!scan) return null;
    scan.status = status;
    scan.results = resultsJson;
    scan.critical_count = critical;
    scan.high_count = high;
    scan.medium_count = medium;
    scan.low_count = low;
    scan.updated_at = new Date().toISOString().replace('T', ' ').slice(0, 19);
    return { ...scan };
  }

  getScan(scanId) {
    const scan = this.scans.get(scanId);
    return scan ? { ...scan } : null;
  }

  getScansByUser(userId) {
    const result = [];
    for (const scan of this.scans.values()) {
      if (scan.user_id === userId) result.push({ ...scan });
    }
    return result.sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
  }

  countRunningScansByUser(userId) {
    let count = 0;
    for (const scan of this.scans.values()) {
      if (scan.user_id === userId && scan.status === 'running') count += 1;
    }
    return count;
  }

  deleteScan(scanId, userId) {
    const scan = this.scans.get(scanId);
    if (scan && scan.user_id === userId) {
      this.scans.delete(scanId);
      return true;
    }
    return false;
  }
}

module.exports = { Database };
