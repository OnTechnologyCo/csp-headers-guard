(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };

  const SAMPLE_VULNERABLE = [
    "HTTP/1.1 200 OK",
    "Content-Type: text/html",
    "Content-Security-Policy: default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "Strict-Transport-Security: max-age=86400",
    "Access-Control-Allow-Origin: *",
    "Access-Control-Allow-Credentials: true",
    "Set-Cookie: session_id=weak123; Path=/",
    "Server: nginx/1.24.0",
    "X-Powered-By: Express"
  ].join("\n");

  const SAMPLE_HARDENED = [
    "HTTP/2 200",
    "Content-Type: text/html; charset=utf-8",
    "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY",
    "Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy: geolocation=(), camera=(), microphone=()",
    "Set-Cookie: session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax",
    "Server: cloudflare"
  ].join("\n");

  function parseHeaders(raw) {
    const map = {};
    let total = 0;
    String(raw || "").split(/\r?\n/).forEach(function (line) {
      const trimmed = line.trim();
      if (!trimmed || /^HTTP\//i.test(trimmed)) return;
      const idx = trimmed.indexOf(":");
      if (idx <= 0) return;
      const key = trimmed.slice(0, idx).trim().toLowerCase();
      const val = trimmed.slice(idx + 1).trim();
      if (!map[key]) map[key] = [];
      map[key].push(val);
      total += 1;
    });
    return { map: map, total: total };
  }

  function auditHeaders(raw) {
    const parsed = parseHeaders(raw);
    const hdrs = parsed.map;
    const findings = [];

    function first(name) {
      return hdrs[name] && hdrs[name].length > 0 ? hdrs[name][0] : "";
    }

    const csp = first("content-security-policy");
    if (!csp) {
      findings.push({
        rule_id: "HDR-001",
        severity: "CRITICAL",
        category: "CSP / PCI DSS 6.4.3",
        message: "Missing Content-Security-Policy (CSP) header.",
        remediation: "Add a strict CSP header (default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none')."
      });
    } else {
      const lower = csp.toLowerCase();
      const bad = [];
      if (lower.includes("'unsafe-inline'")) bad.push("'unsafe-inline'");
      if (lower.includes("'unsafe-eval'")) bad.push("'unsafe-eval'");
      if (/(script-src|default-src)[^;]*(\s\*(\s|;|$))/.test(lower)) bad.push("wildcard '*'");
      if (bad.length > 0) {
        findings.push({
          rule_id: "HDR-001",
          severity: "CRITICAL",
          category: "CSP / PCI DSS 6.4.3",
          message: "Weak Content-Security-Policy allows " + bad.join(", ") + ".",
          remediation: "Replace unsafe-inline/unsafe-eval/wildcards with cryptographic nonces or SHA-256 hashes."
        });
      }
    }

    const hsts = first("strict-transport-security");
    if (!hsts) {
      findings.push({
        rule_id: "HDR-002",
        severity: "HIGH",
        category: "Transport Security",
        message: "Missing Strict-Transport-Security (HSTS) header.",
        remediation: "Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'."
      });
    } else {
      const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
      const maxAge = m ? parseInt(m[1], 10) : 0;
      const hasSub = hsts.toLowerCase().includes("includesubdomains");
      if (maxAge < 31536000 || !hasSub) {
        findings.push({
          rule_id: "HDR-002",
          severity: "HIGH",
          category: "Transport Security",
          message: "Weak HSTS policy (max-age=" + maxAge + ", includeSubDomains=" + (hasSub ? "yes" : "no") + ").",
          remediation: "Use max-age >= 31536000 (1 year) with includeSubDomains."
        });
      }
    }

    if (first("x-content-type-options").toLowerCase() !== "nosniff") {
      findings.push({
        rule_id: "HDR-003",
        severity: "HIGH",
        category: "MIME Sniffing",
        message: "Missing or invalid 'X-Content-Type-Options: nosniff' header.",
        remediation: "Set 'X-Content-Type-Options: nosniff' on all responses."
      });
    }

    const xfo = first("x-frame-options").toUpperCase();
    const hasFrameAncestors = Boolean(csp && csp.toLowerCase().includes("frame-ancestors"));
    if (xfo !== "DENY" && xfo !== "SAMEORIGIN" && !hasFrameAncestors) {
      findings.push({
        rule_id: "HDR-004",
        severity: "HIGH",
        category: "Clickjacking",
        message: "Missing clickjacking defense (neither X-Frame-Options DENY/SAMEORIGIN nor CSP frame-ancestors).",
        remediation: "Add 'frame-ancestors \"none\"' to CSP and 'X-Frame-Options: DENY'."
      });
    }

    const cookies = hdrs["set-cookie"] || [];
    const weakCookies = cookies.filter(function (c) {
      const cl = c.toLowerCase();
      return !cl.includes("httponly") || !cl.includes("secure") || !cl.includes("samesite=");
    }).length;
    if (weakCookies > 0) {
      findings.push({
        rule_id: "HDR-005",
        severity: "CRITICAL",
        category: "Session Cookie Security",
        message: weakCookies + " Set-Cookie header(s) missing HttpOnly, Secure, or SameSite attributes.",
        remediation: "Add 'Secure; HttpOnly; SameSite=Lax' (or Strict) to all session cookies."
      });
    }

    if (first("access-control-allow-origin") === "*" && first("access-control-allow-credentials").toLowerCase() === "true") {
      findings.push({
        rule_id: "HDR-006",
        severity: "CRITICAL",
        category: "CORS Policy",
        message: "Critical CORS misconfiguration: Access-Control-Allow-Origin '*' combined with Allow-Credentials 'true'.",
        remediation: "Allowlist explicit trusted origins instead of '*' when credentials are enabled."
      });
    }

    const missingPriv = [];
    if (!first("referrer-policy")) missingPriv.push("Referrer-Policy");
    if (!first("permissions-policy")) missingPriv.push("Permissions-Policy");
    if (missingPriv.length > 0) {
      findings.push({
        rule_id: "HDR-007",
        severity: "MEDIUM",
        category: "Privacy & Hardening",
        message: "Missing hardening header(s): " + missingPriv.join(", ") + ".",
        remediation: "Set 'Referrer-Policy: strict-origin-when-cross-origin' and 'Permissions-Policy: geolocation=(), camera=(), microphone=()'."
      });
    }

    const leaks = [];
    if (first("x-powered-by")) leaks.push("X-Powered-By");
    if (first("x-aspnet-version")) leaks.push("X-AspNet-Version");
    const server = first("server");
    if (server && /\/\d+\.\d+/.test(server)) leaks.push("Server (" + server + ")");
    if (leaks.length > 0) {
      findings.push({
        rule_id: "HDR-008",
        severity: "MEDIUM",
        category: "Information Disclosure",
        message: "Server/framework version exposed via: " + leaks.join(", ") + ".",
        remediation: "Strip X-Powered-By/X-AspNet-Version and disable Server version tokens."
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "VULNERABLE";

    return { headerCount: parsed.total, score: score, grade: grade, findings: findings };
  }

  function renderAudit(raw) {
    const report = auditHeaders(raw);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "Headers: " + report.headerCount;
    banner.className = "score-banner " + (report.grade === "HARDENED" ? "pass" : report.grade === "NEEDS_HARDENING" ? "warn" : "fail");
    banner.textContent = "HTTP Header Security Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 OWASP Secure Headers & PCI DSS 4.0 (11.6.1) checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("headersInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      input.value = SAMPLE_VULNERABLE;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_VULNERABLE;
    renderAudit(input.value);
  });
})();
