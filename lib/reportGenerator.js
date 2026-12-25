const fs = require('fs');
const path = require('path');
const PDFDocument = require('pdfkit');

const PAGE_W = 595.28; // A4 width in pt
const PAGE_H = 841.89; // A4 height in pt
const MARGIN_L = 44;
const MARGIN_R = 44;
const MARGIN_T = 62;
const MARGIN_B = 54;
const CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R;
const BOTTOM_LIMIT = PAGE_H - MARGIN_B;

const COLORS = {
  navy: '#0f172a',
  navyLight: '#1e293b',
  accent: '#0284c7',
  accentDark: '#0369a1',
  accentSoft: '#e0f2fe',
  teal: '#0f766e',
  tealSoft: '#f0fdfa',
  text: '#1e293b',
  muted: '#64748b',
  subtle: '#94a3b8',
  border: '#cbd5e1',
  borderLight: '#e2e8f0',
  surface: '#f8fafc',
  stripe: '#f1f5f9',
  white: '#ffffff',
  severity: {
    Critical: { fg: '#b91c1c', bg: '#fef2f2', bar: '#dc2626' },
    High: { fg: '#c2410c', bg: '#fff7ed', bar: '#ea580c' },
    Medium: { fg: '#b45309', bg: '#fffbeb', bar: '#d97706' },
    Low: { fg: '#15803d', bg: '#f0fdf4', bar: '#16a34a' },
    Info: { fg: '#475569', bg: '#f1f5f9', bar: '#64748b' },
  },
};

function safeText(value, maxLen = 1200) {
  if (value === null || value === undefined) return '';
  let str = String(value)
    .replace(/<\/?[^>]+>/g, '')
    .replace(/\r\n|\r|\n/g, ' ')
    .replace(/\s+/g, ' ')
    // Keep strictly WinAnsi/Latin-1 safe characters so built-in Helvetica never renders garbled glyphs
    .replace(/[\u2022\u25CF\u25B8]/g, '-')
    .replace(/[\u2192]/g, '->')
    .replace(/[\u2713\u2714]/g, 'OK')
    .replace(/[^\x20-\x7E\xA0-\xFF\u2013\u2014\u2018\u2019\u201C\u201D\u00B7]/g, '')
    .trim();
  if (str.length > maxLen) {
    str = `${str.slice(0, maxLen - 3)}...`;
  }
  return str;
}

function getSevStyle(sev) {
  return COLORS.severity[sev] || COLORS.severity.Info;
}

class ReportGenerator {
  constructor(target, results, scanId) {
    this.target = target;
    this.results = results || {};
    this.scanId = scanId;
    this.reportDir = path.join(process.cwd(), 'static', 'reports');
    fs.mkdirSync(this.reportDir, { recursive: true });
    this.timestamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
  }

  _safeReportPath(ext) {
    const safeName = `${path.basename(String(this.scanId))}.${ext}`;
    const resolved = path.resolve(this.reportDir, safeName);
    if (!resolved.startsWith(this.reportDir + path.sep)) {
      throw new Error('Invalid report path');
    }
    return resolved;
  }

  generateJson() {
    const report = {
      report_metadata: {
        title: 'VAPT Assessment Report',
        scan_id: this.scanId,
        target: this.target,
        generated_at: this.timestamp,
        tool: 'Advanced VAPT Scanner v2.0',
        classification: 'CONFIDENTIAL',
      },
      executive_summary: this._executiveSummary(),
      scope: {
        target: this.target,
        scan_type: 'Automated Security Assessment',
        phases: ['Reconnaissance', 'Enumeration', 'Vulnerability & Config Audit', 'Analysis'],
      },
      methodology: {
        approach: 'Authorized Black-Box Security Audit',
        standards: ['OWASP Top 10 (2025)', 'PTES', 'NIST SP 800-115'],
        phases: {
          recon: 'Technology fingerprinting, crawling, subdomain DNS lookup, path discovery',
          enum: 'Port status checks, banner inspection, OS hinting',
          vuln: 'Reflection checks, DB error leakage, header/CSP/CORS/cookie audits, TLS checks',
          analysis: 'CVSS scoring, risk classification, dynamic OWASP mapping, remediation priority',
        },
      },
      findings: {
        reconnaissance: {
          technologies: this.results.tech || {},
          crawl: this.results.crawl || {},
          subdomains: this.results.subdomains || {},
          directories: this.results.dirs || {},
        },
        enumeration: {
          ports: this.results.ports || {},
          services: this.results.services || {},
          os_detection: this.results.os || {},
        },
        vulnerabilities: {
          xss: this.results.xss || {},
          sqli: this.results.sqli || {},
          lfi: this.results.lfi || {},
          idor: this.results.idor || {},
          csrf: this.results.csrf || {},
          open_redirect: this.results.open_redirect || {},
          headers: this.results.headers || {},
          ssl_tls: this.results.ssl || {},
          client_exposure: this.results.exposure || {},
          dns_security: this.results.dns || {},
          api_endpoints: this.results.api || {},
          owasp: this.results.owasp || {},
        },
        analysis: this.results.analysis || {},
      },
      risk_summary: this._riskSummary(),
      remediation_recommendations: this._remediation(),
      conclusion: this._conclusion(),
    };

    const filePath = this._safeReportPath('json');
    fs.writeFileSync(filePath, JSON.stringify(report, null, 2), 'utf8');
    return path.join('static', 'reports', `${path.basename(String(this.scanId))}.json`);
  }

  _ensureSpace(doc, neededHeight) {
    if (doc.y + neededHeight > BOTTOM_LIMIT) {
      doc.addPage();
      doc.x = MARGIN_L;
      doc.y = MARGIN_T;
      return true;
    }
    return false;
  }

  _sectionHeader(doc, number, title, subtitle) {
    const needed = subtitle ? 52 : 38;
    this._ensureSpace(doc, needed);
    const y = doc.y;

    // Number pill
    doc.roundedRect(MARGIN_L, y, 24, 20, 3).fill(COLORS.navy);
    doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(9)
      .text(String(number).padStart(2, '0'), MARGIN_L, y + 6, { width: 24, align: 'center', lineBreak: false });

    // Section title
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(14)
      .text(safeText(title, 120), MARGIN_L + 32, y + 3, { width: CONTENT_W - 32, lineBreak: false });

    // Accent underline
    doc.moveTo(MARGIN_L, y + 25).lineTo(MARGIN_L + 56, y + 25).lineWidth(2).strokeColor(COLORS.accent).stroke();
    doc.moveTo(MARGIN_L + 56, y + 25).lineTo(MARGIN_L + CONTENT_W, y + 25).lineWidth(0.75).strokeColor(COLORS.border).stroke();

    doc.y = y + 34;
    if (subtitle) {
      doc.fillColor(COLORS.muted).font('Helvetica').fontSize(8.5)
        .text(safeText(subtitle, 220), MARGIN_L, doc.y, { width: CONTENT_W, lineGap: 2 });
      doc.y += 8;
    }
  }

  _drawKvTable(doc, rows, options = {}) {
    const startX = options.x ?? MARGIN_L;
    const width = options.width ?? CONTENT_W;
    const labelW = options.labelWidth ?? 150;
    const valueW = width - labelW - 22;
    const fontSize = options.fontSize ?? 9;

    rows.forEach(([label, rawValue], idx) => {
      const value = safeText(rawValue, 320) || 'N/A';
      doc.font('Helvetica').fontSize(fontSize);
      const valH = doc.heightOfString(value, { width: valueW, lineGap: 1.5 });
      doc.font('Helvetica-Bold').fontSize(fontSize);
      const lblH = doc.heightOfString(safeText(label, 80), { width: labelW - 14, lineGap: 1.5 });
      const rowH = Math.max(22, Math.max(valH, lblH) + 11);

      this._ensureSpace(doc, rowH);
      const y = doc.y;

      doc.rect(startX, y, width, rowH).fill(idx % 2 === 0 ? COLORS.surface : COLORS.white);
      doc.rect(startX, y, width, rowH).lineWidth(0.5).strokeColor(COLORS.borderLight).stroke();

      doc.fillColor(COLORS.navyLight).font('Helvetica-Bold').fontSize(fontSize)
        .text(safeText(label, 80), startX + 10, y + 6, { width: labelW - 14, lineGap: 1.5 });

      const textColor = options.valueColor ? options.valueColor(label, value) : COLORS.text;
      doc.fillColor(textColor).font('Helvetica').fontSize(fontSize)
        .text(value, startX + labelW + 10, y + 6, { width: valueW, lineGap: 1.5 });

      doc.y = y + rowH;
    });
  }

  _drawBadge(doc, label, x, y, width, bg, fg, fontSize = 7.5) {
    doc.roundedRect(x, y, width, 15, 3).fill(bg);
    doc.fillColor(fg).font('Helvetica-Bold').fontSize(fontSize)
      .text(safeText(label, 24).toUpperCase(), x, y + 4, { width, align: 'center', lineBreak: false });
  }

  _drawRiskBar(doc, score, risk, x, y, width) {
    const segments = [
      { w: 0.25, color: '#16a34a', label: 'Low' },
      { w: 0.25, color: '#d97706', label: 'Medium' },
      { w: 0.25, color: '#ea580c', label: 'High' },
      { w: 0.25, color: '#dc2626', label: 'Critical' },
    ];
    let sx = x;
    segments.forEach((seg, i) => {
      const sw = width * seg.w;
      doc.rect(sx, y, sw - (i < segments.length - 1 ? 1.5 : 0), 10).fill(seg.color);
      doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7)
        .text(seg.label, sx, y + 14, { width: sw, align: 'center', lineBreak: false });
      sx += sw;
    });
    const tierOffset = { low: 0.125, medium: 0.375, high: 0.625, critical: 0.875 }[String(risk || '').toLowerCase()] ?? 0.125;
    const markerX = x + tierOffset * width;
    doc.polygon([markerX, y - 2], [markerX - 5, y - 9], [markerX + 5, y - 9]).fill(COLORS.navy);
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(8)
      .text(`Score: ${score} (${safeText(risk, 20)})`, x, y - 22, { width, align: 'right', lineBreak: false });
  }

  _drawSeverityDistribution(doc, sc, x, y, width) {
    const order = ['Critical', 'High', 'Medium', 'Low', 'Info'];
    const total = Math.max(1, order.reduce((s, k) => s + (Number(sc[k]) || 0), 0));
    const labelW = 58;
    const countW = 48;
    const barW = width - labelW - countW - 12;

    order.forEach((sev, idx) => {
      const count = Number(sc[sev]) || 0;
      const pct = Math.round((count / total) * 100);
      const ry = y + idx * 18;
      const st = getSevStyle(sev);

      doc.fillColor(COLORS.navyLight).font('Helvetica-Bold').fontSize(8)
        .text(sev, x, ry + 2, { width: labelW, lineBreak: false });

      doc.roundedRect(x + labelW, ry + 2, barW, 9, 3).fill('#e2e8f0');
      if (count > 0) {
        const fillW = Math.max(6, (count / total) * barW);
        doc.roundedRect(x + labelW, ry + 2, fillW, 9, 3).fill(st.bar);
      }

      doc.fillColor(COLORS.muted).font('Helvetica').fontSize(8)
        .text(`${count} (${pct}%)`, x + labelW + barW + 8, ry + 2, { width: countW, align: 'right', lineBreak: false });
    });
  }

  _renderCoverPage(doc, analysis, risk) {
    const riskStyle = getSevStyle(risk);

    // Top corporate dark band
    doc.rect(0, 0, PAGE_W, 185).fill(COLORS.navy);
    doc.rect(0, 185, PAGE_W, 5).fill(COLORS.accent);

    // Subtle geometric accent on right of cover band
    doc.save();
    doc.fillOpacity(0.08);
    doc.circle(PAGE_W - 40, 60, 130).fill(COLORS.accent);
    doc.circle(PAGE_W + 20, 160, 90).fill(COLORS.white);
    doc.restore();

    // Classification badge
    doc.roundedRect(MARGIN_L, 38, 108, 18, 3).fill('#b91c1c');
    doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(8)
      .text('CONFIDENTIAL', MARGIN_L, 43, { width: 108, align: 'center', lineBreak: false });

    doc.fillColor(COLORS.subtle).font('Helvetica').fontSize(8.5)
      .text('ADVANCED VAPT SCANNER v2.0', MARGIN_L + 120, 43, { width: CONTENT_W - 120, align: 'right', lineBreak: false });

    // Cover Title
    doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(26)
      .text('Vulnerability Assessment &', MARGIN_L, 86, { width: CONTENT_W });
    doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(26)
      .text('Security Audit Report', MARGIN_L, 118, { width: CONTENT_W });

    doc.fillColor('#bae6fd').font('Helvetica').fontSize(11)
      .text('Defensive Web Application Assessment  |  OWASP Top 10 (2025)', MARGIN_L, 156, { width: CONTENT_W });

    // Target highlight card
    const cardY = 228;
    const targetText = safeText(this.target, 240);
    doc.font('Helvetica-Bold').fontSize(13);
    const targetH = doc.heightOfString(targetText, { width: CONTENT_W - 150 });
    const cardH = Math.max(66, targetH + 40);

    doc.roundedRect(MARGIN_L, cardY, CONTENT_W, cardH, 5).fill(COLORS.surface);
    doc.roundedRect(MARGIN_L, cardY, 5, cardH, 2).fill(COLORS.accent);
    doc.roundedRect(MARGIN_L, cardY, CONTENT_W, cardH, 5).lineWidth(0.75).strokeColor(COLORS.border).stroke();

    doc.fillColor(COLORS.muted).font('Helvetica-Bold').fontSize(8)
      .text('ASSESSED TARGET', MARGIN_L + 18, cardY + 13, { width: CONTENT_W - 160, lineBreak: false });
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(13)
      .text(targetText, MARGIN_L + 18, cardY + 29, { width: CONTENT_W - 160 });

    // Overall risk pill centered vertically on right side of target card
    const pillX = MARGIN_L + CONTENT_W - 122;
    const pillY = cardY + Math.round((cardH - 42) / 2);
    doc.roundedRect(pillX, pillY, 106, 42, 4).fill(riskStyle.bg);
    doc.roundedRect(pillX, pillY, 106, 42, 4).lineWidth(1).strokeColor(riskStyle.bar).stroke();
    doc.fillColor(COLORS.muted).font('Helvetica-Bold').fontSize(7)
      .text('OVERALL RISK', pillX, pillY + 8, { width: 106, align: 'center', lineBreak: false });
    doc.fillColor(riskStyle.fg).font('Helvetica-Bold').fontSize(12)
      .text(safeText(risk, 20).toUpperCase(), pillX, pillY + 21, { width: 106, align: 'center', lineBreak: false });

    doc.y = cardY + cardH + 34;

    // Document Control & Metadata Table
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(10.5)
      .text('DOCUMENT CONTROL & ENGAGEMENT METADATA', MARGIN_L, doc.y, { width: CONTENT_W });
    doc.moveTo(MARGIN_L, doc.y + 16).lineTo(MARGIN_L + CONTENT_W, doc.y + 16).lineWidth(1).strokeColor(COLORS.accent).stroke();
    doc.y += 24;

    const totalFindings = (analysis.vulnerabilities || []).length;
    this._drawKvTable(
      doc,
      [
        ['Document Title', 'Vulnerability Assessment & Security Audit Report'],
        ['Target System', this.target],
        ['Scan Identifier', this.scanId],
        ['Generated Timestamp', `${this.timestamp} UTC`],
        ['Assessment Type', 'Authorized Automated Black-Box Security Audit'],
        ['Overall Risk Rating', `${risk} (Weighted Risk Score: ${analysis.risk_score || 0})`],
        ['Total Findings Recorded', `${totalFindings} finding(s) classified across severity tiers`],
        ['Security Standards', 'OWASP Top 10 (2025), PTES, NIST SP 800-115'],
        ['Classification', 'CONFIDENTIAL - Restricted to Authorized Recipients'],
      ],
      {
        labelWidth: 165,
        fontSize: 9.2,
        valueColor: (label) => (label === 'Overall Risk Rating' ? riskStyle.fg : COLORS.text),
      }
    );

    // Bottom legal / authorization disclaimer box
    const noticeY = PAGE_H - 138;
    const noticeH = 74;
    doc.roundedRect(MARGIN_L, noticeY, CONTENT_W, noticeH, 4).fill('#f8fafc');
    doc.roundedRect(MARGIN_L, noticeY, CONTENT_W, noticeH, 4).lineWidth(0.75).strokeColor(COLORS.border).stroke();
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(8.2)
      .text('CONFIDENTIALITY & AUTHORIZED USE NOTICE', MARGIN_L + 14, noticeY + 11, { width: CONTENT_W - 28, lineBreak: false });
    doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7.8)
      .text(
        'This report contains sensitive security assessment findings prepared exclusively for the authorized system owner. ' +
        'Distribution is restricted to personnel with a verified need to know. Testing was conducted in a defensive, non-destructive ' +
        'manner. All findings represent point-in-time observations and should be validated and re-tested after remediation.',
        MARGIN_L + 14,
        noticeY + 25,
        { width: CONTENT_W - 28, lineGap: 2.2 }
      );
  }

  _renderTocAndExecSummary(doc, analysis, sc, risk) {
    doc.addPage();
    doc.x = MARGIN_L;
    doc.y = MARGIN_T;

    // Compact Table of Contents box
    doc.roundedRect(MARGIN_L, doc.y, CONTENT_W, 114, 4).fill(COLORS.surface);
    doc.roundedRect(MARGIN_L, doc.y, CONTENT_W, 114, 4).lineWidth(0.75).strokeColor(COLORS.border).stroke();
    const tocTop = doc.y;
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(10)
      .text('REPORT CONTENTS', MARGIN_L + 14, tocTop + 11, { width: CONTENT_W - 28, lineBreak: false });
    doc.moveTo(MARGIN_L + 14, tocTop + 26).lineTo(MARGIN_L + CONTENT_W - 14, tocTop + 26)
      .lineWidth(0.75).strokeColor(COLORS.borderLight).stroke();

    const tocItems = [
      ['01', 'Executive Summary & Risk Posture'],
      ['02', 'Scope, Methodology & Technical Snapshot'],
      ['03', 'Vulnerability Summary & Detailed Findings'],
      ['04', 'OWASP Top 10 (2025) Compliance Matrix'],
      ['05', 'Prioritized Remediation Roadmap & Conclusion'],
    ];
    tocItems.forEach(([num, label], idx) => {
      const iy = tocTop + 34 + idx * 14.5;
      doc.fillColor(COLORS.accentDark).font('Helvetica-Bold').fontSize(8.8)
        .text(num, MARGIN_L + 16, iy, { width: 22, lineBreak: false });
      doc.fillColor(COLORS.text).font('Helvetica').fontSize(8.8)
        .text(label, MARGIN_L + 38, iy, { width: CONTENT_W - 60, lineBreak: false });
    });

    doc.y = tocTop + 132;

    // Section 1: Executive Summary
    this._sectionHeader(doc, 1, 'Executive Summary & Risk Posture', 'High-level assessment outcome intended for leadership, engineering, and risk stakeholders.');

    const overviewText = safeText(this._executiveSummary().overview, 1000);
    doc.fillColor(COLORS.text).font('Helvetica').fontSize(9.5)
      .text(overviewText, MARGIN_L, doc.y, { width: CONTENT_W, lineGap: 3 });
    doc.y += 16;

    // Severity KPI cards (4 across)
    const kpiGap = 12;
    const kpiW = (CONTENT_W - kpiGap * 3) / 4;
    const kpiY = doc.y;
    const kpis = [
      ['CRITICAL', sc.Critical || 0, COLORS.severity.Critical],
      ['HIGH', sc.High || 0, COLORS.severity.High],
      ['MEDIUM', sc.Medium || 0, COLORS.severity.Medium],
      ['LOW', sc.Low || 0, COLORS.severity.Low],
    ];
    kpis.forEach(([label, count, st], idx) => {
      const kx = MARGIN_L + idx * (kpiW + kpiGap);
      doc.roundedRect(kx, kpiY, kpiW, 62, 4).fill(st.bg);
      doc.roundedRect(kx, kpiY, kpiW, 5, 2).fill(st.bar);
      doc.roundedRect(kx, kpiY, kpiW, 62, 4).lineWidth(0.75).strokeColor(COLORS.borderLight).stroke();

      doc.fillColor(st.fg).font('Helvetica-Bold').fontSize(22)
        .text(String(count), kx, kpiY + 15, { width: kpiW, align: 'center', lineBreak: false });
      doc.fillColor(COLORS.muted).font('Helvetica-Bold').fontSize(7.5)
        .text(label, kx, kpiY + 44, { width: kpiW, align: 'center', lineBreak: false });
    });
    doc.y = kpiY + 80;

    // Risk Gauge & Severity Distribution Card
    const dashH = 122;
    this._ensureSpace(doc, dashH);
    const dashY = doc.y;
    doc.roundedRect(MARGIN_L, dashY, CONTENT_W, dashH, 4).fill(COLORS.surface);
    doc.roundedRect(MARGIN_L, dashY, CONTENT_W, dashH, 4).lineWidth(0.75).strokeColor(COLORS.border).stroke();

    // Left: Risk Gauge
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(9.5)
      .text('Weighted Risk Rating', MARGIN_L + 16, dashY + 14, { width: 220, lineBreak: false });
    this._drawRiskBar(doc, analysis.risk_score || 0, risk, MARGIN_L + 16, dashY + 58, 224);
    doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7.6)
      .text(
        'Overall rating reflects highest finding severity. Score weights: Critical (10), High (7), Medium (4), Low (1).',
        MARGIN_L + 16,
        dashY + 88,
        { width: 224, lineGap: 1.8 }
      );

    // Divider
    doc.moveTo(MARGIN_L + 256, dashY + 14).lineTo(MARGIN_L + 256, dashY + dashH - 14)
      .lineWidth(0.75).strokeColor(COLORS.borderLight).stroke();

    // Right: Severity Distribution
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(9.5)
      .text('Findings Distribution by Severity', MARGIN_L + 272, dashY + 14, { width: 220, lineBreak: false });
    this._drawSeverityDistribution(doc, sc, MARGIN_L + 272, dashY + 32, 220);

    doc.y = dashY + dashH + 18;

    // Key Takeaways callout (deduplicated by finding type with counts)
    const vulns = analysis.vulnerabilities || [];
    const topMap = new Map();
    vulns.forEach((v) => {
      const k = safeText(v.type || v.header || 'Finding', 80);
      if (!topMap.has(k)) topMap.set(k, { title: k, severity: v.severity || 'Info', count: 0 });
      topMap.get(k).count += 1;
    });
    const topItems = Array.from(topMap.values())
      .slice(0, 3)
      .map((item) => `${item.title} (${item.severity}${item.count > 1 ? `, ${item.count} occurrences` : ''})`);
    const takeaways = topItems.length
      ? `Top priority areas identified: ${topItems.join('; ')}. Addressing these items first delivers the largest reduction in external attack surface.`
      : 'No notable automated security misconfigurations were flagged. Continue periodic assessments, dependency updates, and manual business-logic testing.';

    const boxTextH = doc.font('Helvetica').fontSize(8.8).heightOfString(takeaways, { width: CONTENT_W - 32, lineGap: 2 });
    const calloutH = Math.max(46, boxTextH + 28);
    this._ensureSpace(doc, calloutH);
    const cy = doc.y;
    doc.roundedRect(MARGIN_L, cy, CONTENT_W, calloutH, 4).fill(COLORS.accentSoft);
    doc.roundedRect(MARGIN_L, cy, 4, calloutH, 2).fill(COLORS.accent);
    doc.fillColor(COLORS.accentDark).font('Helvetica-Bold').fontSize(8.2)
      .text('KEY STRATEGIC TAKEAWAY', MARGIN_L + 14, cy + 9, { width: CONTENT_W - 28, lineBreak: false });
    doc.fillColor(COLORS.text).font('Helvetica').fontSize(8.8)
      .text(takeaways, MARGIN_L + 14, cy + 22, { width: CONTENT_W - 28, lineGap: 2 });
    doc.y = cy + calloutH + 16;
  }

  _renderTechnicalSnapshot(doc) {
    // Keep Technical Snapshot & Service Enumeration grouped cleanly on its own page
    doc.addPage();
    doc.x = MARGIN_L;
    doc.y = MARGIN_T;
    this._sectionHeader(doc, 2, 'Scope, Methodology & Technical Snapshot', 'Environment metadata, transport posture, and surface discovery metrics collected during assessment.');

    const tech = this.results.tech || {};
    const crawl = this.results.crawl || {};
    const ports = this.results.ports || {};
    const sslInfo = (this.results.ssl && this.results.ssl.info) || {};
    const dirs = (this.results.dirs && this.results.dirs.found) || [];
    const apiFound = (this.results.api && this.results.api.found) || [];
    const subs = (this.results.subdomains && this.results.subdomains.found) || [];

    const frameworks = Array.isArray(tech.frameworks) && tech.frameworks.length ? tech.frameworks.join(', ') : 'None detected';
    const openPorts = Array.isArray(ports.open) && ports.open.length ? ports.open.join(', ') : 'None detected';

    this._drawKvTable(
      doc,
      [
        ['Assessment Methodology', 'OWASP Top 10 (2025), PTES, NIST SP 800-115 (Black-Box Defensive Audit)'],
        ['Web Server / Runtime', `${tech.server || 'Unknown'}  |  X-Powered-By: ${tech.powered_by || 'Hidden'}`],
        ['CMS / Frameworks', `CMS: ${tech.cms || 'Not detected'}  |  Frameworks: ${frameworks}`],
        ['TLS / SSL Posture', `Enabled: ${sslInfo.enabled ? 'Yes' : 'No'}  |  Protocol: ${sslInfo.version || 'N/A'}  |  Days Remaining: ${sslInfo.days_remaining ?? 'N/A'}`],
        ...(this.results.dns && !this.results.dns.skipped && this.results.dns.info
          ? [[
              'DNS / Email Posture',
              `SPF: ${this.results.dns.info.spf ? 'Present' : 'Not found'}  |  DMARC: ${this.results.dns.info.dmarc ? 'Present' : 'Not found'}  |  CAA: ${(this.results.dns.info.caa || []).length} record(s)`,
            ]]
          : []),
        ['Crawl & Attack Surface', `Pages: ${crawl.pages_crawled || 0}  |  Links: ${(crawl.links || []).length}  |  Forms: ${(crawl.forms || []).length}`],
        ['Discovery Summary', `Subdomains: ${subs.length}  |  Paths Checked: ${(this.results.dirs && this.results.dirs.total_checked) || dirs.length}  |  API Endpoints: ${apiFound.length}`],
        ['Open Ports Identified', `(${(ports.open || []).length}) ${openPorts}`],
      ],
      { labelWidth: 165, fontSize: 8.6 }
    );
    doc.y += 16;

    // Interesting discovered paths / APIs (compact, capped to avoid bloated reports)
    const notableDirs = dirs.filter((d) => d.critical || d.directory_listing || d.status >= 500 || (d.interesting && d.status === 200)).slice(0, 12);
    if (notableDirs.length > 0) {
      this._ensureSpace(doc, 60);
      doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(9.5)
        .text('Notable Discovered Paths (Top 12)', MARGIN_L, doc.y, { width: CONTENT_W, lineBreak: false });
      doc.y += 14;

      const cols = [
        { label: 'Path', w: 220 },
        { label: 'HTTP', w: 52 },
        { label: 'Size', w: 62 },
        { label: 'Observation', w: CONTENT_W - 334 },
      ];
      // Header
      const hy = doc.y;
      doc.rect(MARGIN_L, hy, CONTENT_W, 20).fill(COLORS.navyLight);
      let cx = MARGIN_L;
      cols.forEach((c) => {
        doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(8)
          .text(c.label, cx + 8, hy + 6, { width: c.w - 12, lineBreak: false });
        cx += c.w;
      });
      doc.y = hy + 20;

      notableDirs.forEach((d, idx) => {
        const note = safeText(
          d.note || (d.status >= 500 ? 'Server error (HTTP 5xx)' : d.directory_listing ? 'Directory listing enabled' : 'Accessible resource'),
          100
        );
        const pText = safeText(d.path || d.url || '/', 100);
        const rowH = Math.max(
          19,
          Math.max(
            doc.font('Helvetica').fontSize(8).heightOfString(pText, { width: cols[0].w - 12 }),
            doc.font('Helvetica').fontSize(8).heightOfString(note, { width: cols[3].w - 12 })
          ) + 9
        );
        this._ensureSpace(doc, rowH);
        const ry = doc.y;
        doc.rect(MARGIN_L, ry, CONTENT_W, rowH).fill(idx % 2 === 0 ? COLORS.surface : COLORS.white);
        doc.rect(MARGIN_L, ry, CONTENT_W, rowH).lineWidth(0.5).strokeColor(COLORS.borderLight).stroke();

        cx = MARGIN_L;
        doc.fillColor(COLORS.text).font('Helvetica').fontSize(8).text(pText, cx + 8, ry + 5, { width: cols[0].w - 12 });
        cx += cols[0].w;
        doc.fillColor(d.status >= 500 ? COLORS.severity.High.fg : COLORS.text).font('Helvetica-Bold').fontSize(8)
          .text(String(d.status || '-'), cx + 8, ry + 5, { width: cols[1].w - 12, lineBreak: false });
        cx += cols[1].w;
        doc.fillColor(COLORS.muted).font('Helvetica').fontSize(8)
          .text(`${d.size ?? 0} B`, cx + 8, ry + 5, { width: cols[2].w - 12, lineBreak: false });
        cx += cols[2].w;
        doc.fillColor(d.critical ? COLORS.severity.Critical.fg : COLORS.muted).font('Helvetica').fontSize(8)
          .text(note, cx + 8, ry + 5, { width: cols[3].w - 12 });

        doc.y = ry + rowH;
      });
      doc.y += 16;
    }

    // Service Enumeration Table (if service banners were discovered)
    const services = this.results.services || {};
    const svcEntries = Object.entries(services)
      .filter(([, info]) => info && typeof info === 'object')
      .sort(([a], [b]) => Number(a) - Number(b))
      .slice(0, 20);
    if (svcEntries.length > 0) {
      this._ensureSpace(doc, 60);
      doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(9.5)
        .text(`Open Ports & Service Enumeration (${svcEntries.length})`, MARGIN_L, doc.y, { width: CONTENT_W, lineBreak: false });
      doc.y += 14;

      const sCols = [
        { label: 'Port', w: 54 },
        { label: 'Service', w: 88 },
        { label: 'Risk', w: 66 },
        { label: 'Banner / Version', w: CONTENT_W - 208 },
      ];
      const drawSvcHeader = () => {
        this._ensureSpace(doc, 26);
        const hy = doc.y;
        doc.rect(MARGIN_L, hy, CONTENT_W, 20).fill(COLORS.navyLight);
        let cx = MARGIN_L;
        sCols.forEach((c) => {
          doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(8)
            .text(c.label, cx + 8, hy + 6, { width: c.w - 12, lineBreak: false });
          cx += c.w;
        });
        doc.y = hy + 20;
      };
      drawSvcHeader();

      svcEntries.forEach(([port, info], idx) => {
        const svcName = safeText(info.service || 'Unknown', 40);
        const riskLabel = safeText(info.risk || 'Low', 18);
        const st = getSevStyle(riskLabel);
        const banner = safeText(info.banner || 'No banner disclosed', 140);

        const bannerH = doc.font('Helvetica').fontSize(7.6).heightOfString(banner, { width: sCols[3].w - 14, lineGap: 1.4 });
        const rowH = Math.max(20, bannerH + 9);
        if (doc.y + rowH > BOTTOM_LIMIT) {
          doc.addPage();
          doc.x = MARGIN_L;
          doc.y = MARGIN_T;
          drawSvcHeader();
        }
        const ry = doc.y;
        doc.rect(MARGIN_L, ry, CONTENT_W, rowH).fill(idx % 2 === 0 ? COLORS.surface : COLORS.white);
        doc.rect(MARGIN_L, ry, CONTENT_W, rowH).lineWidth(0.5).strokeColor(COLORS.borderLight).stroke();

        let cx = MARGIN_L;
        doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(8)
          .text(String(port), cx + 8, ry + 6, { width: sCols[0].w - 12, lineBreak: false });
        cx += sCols[0].w;
        doc.fillColor(COLORS.text).font('Helvetica').fontSize(8)
          .text(svcName, cx + 8, ry + 6, { width: sCols[1].w - 12, lineBreak: false });
        cx += sCols[1].w;
        this._drawBadge(doc, riskLabel, cx + 5, ry + Math.round((rowH - 15) / 2), sCols[2].w - 10, st.bg, st.fg, 6.8);
        cx += sCols[2].w;
        doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7.6)
          .text(banner, cx + 8, ry + 5.5, { width: sCols[3].w - 14, lineGap: 1.4 });

        doc.y = ry + rowH;
      });
      doc.y += 16;
    }
  }

  _renderFindingsRegister(doc, analysis) {
    // Prevent orphaned section heading / table header at bottom of previous page
    if (doc.y > MARGIN_T + 10) {
      doc.addPage();
      doc.x = MARGIN_L;
      doc.y = MARGIN_T;
    }
    const totalVulns = (analysis.vulnerabilities || []).length;
    const subtitle = totalVulns > 40
      ? `Showing top 40 of ${totalVulns} deduplicated findings ordered by severity and CVSS v3.1 score (full list available in JSON export).`
      : 'Deduplicated findings ordered by severity and CVSS v3.1 score, with actionable remediation guidance.';
    this._sectionHeader(doc, 3, 'Vulnerability Summary & Detailed Findings', subtitle);

    const vulns = (analysis.vulnerabilities || []).slice(0, 40);
    if (vulns.length === 0) {
      const boxY = doc.y;
      doc.roundedRect(MARGIN_L, boxY, CONTENT_W, 42, 4).fill(COLORS.severity.Low.bg);
      doc.roundedRect(MARGIN_L, boxY, 4, 42, 2).fill(COLORS.severity.Low.bar);
      doc.fillColor(COLORS.severity.Low.fg).font('Helvetica-Bold').fontSize(9.5)
        .text('No notable security misconfigurations or vulnerabilities identified during automated testing.', MARGIN_L + 16, boxY + 15, { width: CONTENT_W - 28 });
      doc.y = boxY + 58;
      return;
    }

    // Compact Findings Index Table
    const cols = [
      { label: '#', w: 28 },
      { label: 'Finding', w: 215 },
      { label: 'Severity', w: 68 },
      { label: 'CVSS', w: 46 },
      { label: 'Location / Header', w: CONTENT_W - 357 },
    ];

    const drawTableHeader = () => {
      this._ensureSpace(doc, 26);
      const hy = doc.y;
      doc.rect(MARGIN_L, hy, CONTENT_W, 20).fill(COLORS.navy);
      let cx = MARGIN_L;
      cols.forEach((c) => {
        doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(8)
          .text(c.label, cx + 6, hy + 6, { width: c.w - 10, lineBreak: false });
        cx += c.w;
      });
      doc.y = hy + 20;
    };

    drawTableHeader();
    vulns.forEach((v, idx) => {
      const title = safeText(v.type || v.header || 'Finding', 110);
      const loc = safeText(v.header || v.url || v.parameter || 'Target-wide', 95);
      const sev = v.severity || 'Info';
      const st = getSevStyle(sev);

      const h1 = doc.font('Helvetica-Bold').fontSize(8).heightOfString(title, { width: cols[1].w - 10 });
      const h2 = doc.font('Helvetica').fontSize(7.6).heightOfString(loc, { width: cols[4].w - 10 });
      const rowH = Math.max(21, Math.max(h1, h2) + 9);

      if (doc.y + rowH > BOTTOM_LIMIT) {
        doc.addPage();
        doc.x = MARGIN_L;
        doc.y = MARGIN_T;
        drawTableHeader();
      }
      const ry = doc.y;
      doc.rect(MARGIN_L, ry, CONTENT_W, rowH).fill(idx % 2 === 0 ? COLORS.surface : COLORS.white);
      doc.rect(MARGIN_L, ry, CONTENT_W, rowH).lineWidth(0.5).strokeColor(COLORS.borderLight).stroke();

      let cx = MARGIN_L;
      doc.fillColor(COLORS.muted).font('Helvetica-Bold').fontSize(8)
        .text(String(idx + 1), cx + 6, ry + 6, { width: cols[0].w - 10, lineBreak: false });
      cx += cols[0].w;
      doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(8)
        .text(title, cx + 6, ry + 5.5, { width: cols[1].w - 10 });
      cx += cols[1].w;
      this._drawBadge(doc, sev, cx + 5, ry + Math.round((rowH - 15) / 2), cols[2].w - 10, st.bg, st.fg, 6.8);
      cx += cols[2].w;
      doc.fillColor(COLORS.text).font('Helvetica-Bold').fontSize(8)
        .text(v.cvss !== undefined ? String(v.cvss) : 'N/A', cx + 6, ry + 6, { width: cols[3].w - 10, align: 'center', lineBreak: false });
      cx += cols[3].w;
      doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7.6)
        .text(loc, cx + 6, ry + 5.5, { width: cols[4].w - 10 });

      doc.y = ry + rowH;
    });

    doc.y += 18;

    // Detailed Finding Cards (measured height prevents any mid-card splits or overlaps)
    this._ensureSpace(doc, 40);
    doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(10.5)
      .text('Detailed Finding Records', MARGIN_L, doc.y, { width: CONTENT_W, lineBreak: false });
    doc.y += 16;

    vulns.forEach((v, idx) => {
      const sev = v.severity || 'Info';
      const st = getSevStyle(sev);
      const title = safeText(`${idx + 1}. ${v.type || v.header || 'Finding'}`, 140);
      const innerW = CONTENT_W - 28;

      const fields = [];
      const metaParts = [];
      if (v.cwe) metaParts.push(safeText(v.cwe, 30));
      if (v.owasp) metaParts.push(`OWASP ${safeText(v.owasp, 30)}`);
      if (v.confidence) metaParts.push(`Confidence: ${safeText(v.confidence, 24)}`);
      if (metaParts.length > 0) fields.push(['Classification', metaParts.join('  |  '), COLORS.accentDark]);
      if (v.header) fields.push(['Header', safeText(v.header, 220), COLORS.text]);
      if (v.url) fields.push(['Affected URL', safeText(v.url, 320), COLORS.text]);
      if (v.parameter) fields.push(['Parameter', safeText(v.parameter, 120), COLORS.text]);
      if (v.description) fields.push(['Description', safeText(v.description, 520), COLORS.text]);
      if (v.evidence) fields.push(['Evidence', safeText(v.evidence, 400), COLORS.muted]);
      if (v.remediation) fields.push(['Remediation', safeText(v.remediation, 520), COLORS.teal]);

      const labelW = 78;
      const valW = innerW - labelW - 6;

      // Measure header height
      const titleH = doc.font('Helvetica-Bold').fontSize(9.5).heightOfString(title, { width: CONTENT_W - 150 });
      const headH = Math.max(24, titleH + 12);

      // Measure field heights with the exact font/size used during rendering
      const fieldHeights = fields.map(([label, text]) => {
        const fontName = label === 'Evidence' ? 'Courier' : 'Helvetica';
        const fontSize = label === 'Evidence' ? 7.6 : 8.2;
        return Math.max(12, doc.font(fontName).fontSize(fontSize).heightOfString(text, { width: valW, lineGap: 1.5 }));
      });
      const bodyH = fieldHeights.reduce((sum, h) => sum + h + 5, 6);
      const cardH = Math.min(headH + bodyH + 8, BOTTOM_LIMIT - MARGIN_T - 4);

      this._ensureSpace(doc, cardH + 10);
      const cy = doc.y;

      // Card container + left severity bar
      doc.roundedRect(MARGIN_L, cy, CONTENT_W, cardH, 4).fill(COLORS.white);
      doc.roundedRect(MARGIN_L, cy, CONTENT_W, headH, 4).fill(COLORS.surface);
      doc.rect(MARGIN_L, cy + headH - 4, CONTENT_W, 4).fill(COLORS.surface);
      doc.roundedRect(MARGIN_L, cy, 4, cardH, 2).fill(st.bar);
      doc.roundedRect(MARGIN_L, cy, CONTENT_W, cardH, 4).lineWidth(0.75).strokeColor(COLORS.border).stroke();
      doc.moveTo(MARGIN_L + 4, cy + headH).lineTo(MARGIN_L + CONTENT_W, cy + headH).lineWidth(0.5).strokeColor(COLORS.borderLight).stroke();

      // Title + severity/CVSS badge
      doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(9.5)
        .text(title, MARGIN_L + 14, cy + 7, { width: CONTENT_W - 155 });
      this._drawBadge(doc, `${sev}  |  CVSS ${v.cvss ?? 'N/A'}`, MARGIN_L + CONTENT_W - 126, cy + 5, 114, st.bg, st.fg, 7.2);

      // Fields
      let fy = cy + headH + 7;
      fields.forEach(([label, text, color], fIdx) => {
        const fh = fieldHeights[fIdx];
        if (fy + fh > cy + cardH - 4) return;
        doc.fillColor(label === 'Remediation' ? COLORS.teal : COLORS.navyLight).font('Helvetica-Bold').fontSize(8)
          .text(`${label}:`, MARGIN_L + 14, fy, { width: labelW, lineBreak: false });
        doc.fillColor(color).font(label === 'Evidence' ? 'Courier' : 'Helvetica').fontSize(label === 'Evidence' ? 7.6 : 8.2)
          .text(text, MARGIN_L + 14 + labelW, fy, { width: valW, lineGap: 1.5 });
        fy += fh + 5;
      });

      doc.y = cy + cardH + 9;
    });
  }

  _renderOwaspMatrix(doc) {
    const owaspFindings = (this.results.owasp && this.results.owasp.findings) || [];
    if (owaspFindings.length === 0) return;

    // Start OWASP matrix cleanly if less than ~300pt remains
    if (doc.y > BOTTOM_LIMIT - 220) {
      doc.addPage();
      doc.x = MARGIN_L;
      doc.y = MARGIN_T;
    } else {
      doc.y += 10;
    }

    this._sectionHeader(
      doc,
      4,
      'OWASP Top 10 (2025) Compliance Matrix',
      'Automated findings mapped against the current OWASP Top 10 (2025) web application security standard.'
    );

    const cols = [
      { label: 'OWASP Category (2025)', w: 185 },
      { label: 'Rating', w: 62 },
      { label: 'CVSS', w: 42 },
      { label: 'Assessment Status & Checks', w: CONTENT_W - 289 },
    ];

    const drawHeader = () => {
      this._ensureSpace(doc, 26);
      const hy = doc.y;
      doc.rect(MARGIN_L, hy, CONTENT_W, 20).fill(COLORS.navy);
      let cx = MARGIN_L;
      cols.forEach((c) => {
        doc.fillColor(COLORS.white).font('Helvetica-Bold').fontSize(8)
          .text(c.label, cx + 8, hy + 6, { width: c.w - 12, lineBreak: false });
        cx += c.w;
      });
      doc.y = hy + 20;
    };

    drawHeader();
    owaspFindings.forEach((f, idx) => {
      const sev = f.severity || 'Low';
      const st = getSevStyle(sev);
      const catText = safeText(f.category || '', 90);
      const checksText = Array.isArray(f.checks) && f.checks.length ? `Checks: ${safeText(f.checks.join(', '), 200)}` : '';
      const statusText = safeText(f.status || 'Reviewed', 280);

      const hCat = doc.font('Helvetica-Bold').fontSize(8.2).heightOfString(catText, { width: cols[0].w - 14, lineGap: 1.5 });
      const hStat = doc.font('Helvetica').fontSize(8).heightOfString(statusText, { width: cols[3].w - 14, lineGap: 1.5 });
      const hChk = checksText ? doc.font('Helvetica').fontSize(7.1).heightOfString(checksText, { width: cols[3].w - 14, lineGap: 1.2 }) + 3 : 0;
      const rowH = Math.max(28, Math.max(hCat, hStat + hChk) + 12);

      if (doc.y + rowH > BOTTOM_LIMIT) {
        doc.addPage();
        doc.x = MARGIN_L;
        doc.y = MARGIN_T;
        drawHeader();
      }

      const ry = doc.y;
      doc.rect(MARGIN_L, ry, CONTENT_W, rowH).fill(idx % 2 === 0 ? COLORS.surface : COLORS.white);
      doc.rect(MARGIN_L, ry, CONTENT_W, rowH).lineWidth(0.5).strokeColor(COLORS.borderLight).stroke();

      let cx = MARGIN_L;
      doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(8.2)
        .text(catText, cx + 8, ry + 6, { width: cols[0].w - 14, lineGap: 1.5 });
      cx += cols[0].w;

      this._drawBadge(doc, sev, cx + 5, ry + Math.round((rowH - 15) / 2), cols[1].w - 10, st.bg, st.fg, 6.8);
      cx += cols[1].w;

      doc.fillColor(COLORS.text).font('Helvetica-Bold').fontSize(8.2)
        .text(f.cvss !== undefined ? String(f.cvss) : 'N/A', cx + 4, ry + Math.round((rowH - 9) / 2), { width: cols[2].w - 8, align: 'center', lineBreak: false });
      cx += cols[2].w;

      doc.fillColor(COLORS.text).font('Helvetica').fontSize(8)
        .text(statusText, cx + 8, ry + 6, { width: cols[3].w - 14, lineGap: 1.5 });
      if (checksText) {
        doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7.1)
          .text(checksText, cx + 8, ry + 6 + hStat + 3, { width: cols[3].w - 14, lineGap: 1.2 });
      }

      doc.y = ry + rowH;
    });

    doc.y += 16;
  }

  _renderRoadmapAndConclusion(doc, analysis) {
    // Keep Section 5 heading together with its phased roadmap cards
    if (doc.y > MARGIN_T + 10) {
      doc.addPage();
      doc.x = MARGIN_L;
      doc.y = MARGIN_T;
    }
    this._sectionHeader(
      doc,
      5,
      'Prioritized Remediation Roadmap & Conclusion',
      'Recommended phased execution plan to remediate identified risks efficiently.'
    );

    const vulns = analysis.vulnerabilities || [];
    const phases = [
      {
        title: 'Phase 1 - Immediate (0-7 Days)',
        badge: 'Critical & High',
        style: COLORS.severity.Critical,
        items: vulns.filter((v) => v.severity === 'Critical' || v.severity === 'High'),
      },
      {
        title: 'Phase 2 - Short-Term (7-30 Days)',
        badge: 'Medium',
        style: COLORS.severity.Medium,
        items: vulns.filter((v) => v.severity === 'Medium'),
      },
      {
        title: 'Phase 3 - Hardening (30-90 Days)',
        badge: 'Low & Best Practices',
        style: COLORS.severity.Low,
        items: vulns.filter((v) => v.severity === 'Low' || v.severity === 'Info'),
      },
    ];

    phases.forEach((p) => {
      // Group duplicate findings by type so executive roadmap never repeats the same advice
      const grouped = new Map();
      p.items.forEach((v) => {
        const key = safeText(v.type || v.header || 'Finding', 80);
        if (!grouped.has(key)) {
          grouped.set(key, {
            title: key,
            count: 0,
            remediation: safeText(v.remediation || 'Apply security hardening best practices.', 240),
          });
        }
        grouped.get(key).count += 1;
      });
      const displayGroups = Array.from(grouped.values()).slice(0, 6);
      const summaryLines = displayGroups.length
        ? displayGroups.map((g) => `- ${g.title}${g.count > 1 ? ` (${g.count} occurrences)` : ''}: ${g.remediation}`)
        : ['- No findings assigned to this phase. Maintain routine monitoring and regression testing.'];

      const bodyText = summaryLines.join('\n');
      const bodyH = doc.font('Helvetica').fontSize(8.2).heightOfString(bodyText, { width: CONTENT_W - 28, lineGap: 2 });
      const boxH = Math.max(48, bodyH + 34);

      this._ensureSpace(doc, boxH + 10);
      const py = doc.y;
      doc.roundedRect(MARGIN_L, py, CONTENT_W, boxH, 4).fill(COLORS.surface);
      doc.roundedRect(MARGIN_L, py, 4, boxH, 2).fill(p.style.bar);
      doc.roundedRect(MARGIN_L, py, CONTENT_W, boxH, 4).lineWidth(0.75).strokeColor(COLORS.borderLight).stroke();

      doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(9)
        .text(p.title, MARGIN_L + 14, py + 9, { width: CONTENT_W - 140, lineBreak: false });
      this._drawBadge(doc, `${p.badge} (${p.items.length})`, MARGIN_L + CONTENT_W - 132, py + 6, 120, p.style.bg, p.style.fg, 6.8);

      doc.fillColor(COLORS.text).font('Helvetica').fontSize(8.2)
        .text(bodyText, MARGIN_L + 14, py + 26, { width: CONTENT_W - 28, lineGap: 2 });

      doc.y = py + boxH + 9;
    });

    // Conclusion card
    const conclusion = safeText(this._conclusion(), 500);
    const cH = Math.max(58, doc.font('Helvetica').fontSize(9).heightOfString(conclusion, { width: CONTENT_W - 28, lineGap: 2.5 }) + 34);
    this._ensureSpace(doc, cH + 12);
    const cy = doc.y + 4;
    doc.roundedRect(MARGIN_L, cy, CONTENT_W, cH, 4).fill(COLORS.navy);
    doc.fillColor('#bae6fd').font('Helvetica-Bold').fontSize(8.2)
      .text('CONCLUSION & NEXT STEPS', MARGIN_L + 14, cy + 10, { width: CONTENT_W - 28, lineBreak: false });
    doc.fillColor(COLORS.white).font('Helvetica').fontSize(9)
      .text(conclusion, MARGIN_L + 14, cy + 25, { width: CONTENT_W - 28, lineGap: 2.5 });
    doc.y = cy + cH + 12;
  }

  _applyHeadersAndFooters(doc) {
    // Capture buffered page range ONCE before switching pages.
    // Zero out margins while stamping headers/footers so PDFKit never creates ghost/blank pages.
    const range = doc.bufferedPageRange();
    const totalPages = range.count;
    const shortTarget = safeText(this.target, 55);

    for (let i = 0; i < totalPages; i += 1) {
      doc.switchToPage(range.start + i);
      const savedMargins = { ...doc.page.margins };
      doc.page.margins = { top: 0, bottom: 0, left: 0, right: 0 };

      // Running header on content pages (skip cover page)
      if (i > 0) {
        doc.rect(0, 0, PAGE_W, 4).fill(COLORS.navy);
        doc.fillColor(COLORS.navy).font('Helvetica-Bold').fontSize(7.5)
          .text('VAPT SECURITY ASSESSMENT REPORT', MARGIN_L, 20, { width: 220, lineBreak: false });
        doc.fillColor(COLORS.muted).font('Helvetica').fontSize(7.5)
          .text(shortTarget, MARGIN_L + 180, 20, { width: CONTENT_W - 260, align: 'center', lineBreak: false });
        doc.fillColor('#b91c1c').font('Helvetica-Bold').fontSize(7.2)
          .text('CONFIDENTIAL', MARGIN_L + CONTENT_W - 76, 20, { width: 76, align: 'right', lineBreak: false });
        doc.moveTo(MARGIN_L, 34).lineTo(MARGIN_L + CONTENT_W, 34)
          .lineWidth(0.75).strokeColor(COLORS.border).stroke();
      }

      // Running footer on every page (strictly outside content area, lineBreak: false prevents overlap/overflow)
      const footerLineY = PAGE_H - 36;
      const footerTextY = PAGE_H - 28;
      doc.moveTo(MARGIN_L, footerLineY).lineTo(MARGIN_L + CONTENT_W, footerLineY)
        .lineWidth(0.6).strokeColor(COLORS.border).stroke();
      doc.fillColor(COLORS.subtle).font('Helvetica').fontSize(7.5)
        .text('Advanced VAPT Scanner v2.0  |  OWASP Top 10 (2025)  |  CONFIDENTIAL', MARGIN_L, footerTextY, {
          width: CONTENT_W - 90,
          lineBreak: false,
        });
      doc.fillColor(COLORS.muted).font('Helvetica-Bold').fontSize(7.5)
        .text(`Page ${i + 1} of ${totalPages}`, MARGIN_L + CONTENT_W - 85, footerTextY, {
          width: 85,
          align: 'right',
          lineBreak: false,
        });

      doc.page.margins = savedMargins;
    }
  }

  generatePdf() {
    return new Promise((resolve, reject) => {
      let filePath;
      try {
        filePath = this._safeReportPath('pdf');
      } catch (err) {
        return reject(err);
      }

      const doc = new PDFDocument({
        size: 'A4',
        margins: { top: MARGIN_T, bottom: MARGIN_B, left: MARGIN_L, right: MARGIN_R },
        bufferPages: true,
        autoFirstPage: true,
        info: {
          Title: `VAPT Security Audit Report - ${safeText(this.target, 80)}`,
          Author: 'Advanced VAPT Scanner v2.0',
          Subject: 'OWASP Top 10 (2025) Security Assessment',
        },
      });
      const stream = fs.createWriteStream(filePath);
      doc.pipe(stream);

      const analysis = this.results.analysis || {};
      const sc = analysis.severity_counts || {};
      const risk = analysis.overall_risk || 'Unknown';

      this._renderCoverPage(doc, analysis, risk);
      this._renderTocAndExecSummary(doc, analysis, sc, risk);
      this._renderTechnicalSnapshot(doc);
      this._renderFindingsRegister(doc, analysis);
      this._renderOwaspMatrix(doc);
      this._renderRoadmapAndConclusion(doc, analysis);
      this._applyHeadersAndFooters(doc);

      doc.end();
      stream.on('finish', () => resolve(path.join('static', 'reports', `${path.basename(String(this.scanId))}.pdf`)));
      stream.on('error', reject);
    });
  }

  _executiveSummary() {
    const analysis = this.results.analysis || {};
    const sc = analysis.severity_counts || {};
    const risk = analysis.overall_risk || 'Unknown';
    const total = Object.values(sc).reduce((sum, n) => sum + (Number(n) || 0), 0);
    const overview =
      `An automated defensive security assessment was conducted against the target '${this.target}'. ` +
      `The assessment identified ${total} security finding(s), comprising ${sc.Critical || 0} Critical, ` +
      `${sc.High || 0} High, ${sc.Medium || 0} Medium, and ${sc.Low || 0} Low severity issues. ` +
      `Based on the highest verified finding severity and OWASP Top 10 (2025) risk evaluation, the overall risk rating is ${risk}. ` +
      `Stakeholders should prioritize remediation of Critical and High severity findings before addressing lower-risk hardening items.`;
    return { overview, risk, total_findings: total, severity_counts: sc };
  }

  _riskSummary() {
    const analysis = this.results.analysis || {};
    return {
      overall: analysis.overall_risk || 'Unknown',
      score: analysis.risk_score || 0,
      counts: analysis.severity_counts || {},
    };
  }

  _remediation() {
    const vulns = (this.results.analysis && this.results.analysis.vulnerabilities) || [];
    return vulns
      .filter((v) => v.remediation || v.type)
      .map((v) => ({
        finding: v.type || v.header || 'Finding',
        priority: v.severity || 'Low',
        recommendation: v.remediation || 'Review and apply security best practices',
        cvss: v.cvss || 0,
      }));
  }

  _conclusion() {
    const analysis = this.results.analysis || {};
    const risk = analysis.overall_risk || 'Unknown';
    const sc = analysis.severity_counts || {};
    return (
      `The automated security assessment of '${this.target}' has completed with an overall risk rating of ${risk}. ` +
      `Immediate attention is advised for ${sc.Critical || 0} critical and ${sc.High || 0} high-severity findings, ` +
      `followed by validation re-testing once remediations are deployed.`
    );
  }
}

module.exports = { ReportGenerator };
