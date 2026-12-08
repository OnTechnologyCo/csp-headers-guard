# Live Market & Regulatory Verification Report — CSP & Headers Guard

- **Cycle:** 79 (2026-12-08 KST)
- **Domain Slug:** `http-security-headers-csp-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-08:
1. **OWASP Secure Headers Project (OSHP)** (`https://owasp.org/projects/secure-headers-project`)
   - Confirmed official OWASP standard for HTTP response headers that restrict browser-side attacks (XSS, clickjacking, MIME sniffing, protocol downgrade).
2. **MDN Web Docs — Content Security Policy (CSP)** (`https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP`)
   - Confirmed CSP directive semantics (`default-src`, `script-src`, `frame-ancestors`, `'unsafe-inline'`, `'unsafe-eval'`).
3. **Market & Regulatory Validation**
   - **PCI DSS v4.0 Requirements 6.4.3 & 11.6.1** (mandatory since March 31, 2025; active QSA audits throughout 2026) mandate monitoring & integrity of security-impacting HTTP headers (CSP, HSTS) on payment pages.
   - Commercial client-side header/CSP compliance SaaS platforms charge **$99–$999+/yr** (developer tier) up to custom enterprise contracts.

## 2. Product Positioning & 8 OWASP / PCI DSS 4.0 Rules
**CSP & Headers Guard** is a zero-dependency Python CLI + 100% client-side auditor for raw HTTP response headers (`curl -I` output):
- `HDR-001` (CRITICAL): Missing CSP or unsafe `'unsafe-inline'` / `'unsafe-eval'` / wildcard `*`
- `HDR-002` (HIGH): Missing or weak HSTS (`max-age < 31536000` or missing `includeSubDomains`)
- `HDR-003` (HIGH): Missing `X-Content-Type-Options: nosniff`
- `HDR-004` (HIGH): Missing clickjacking guard (`X-Frame-Options` or CSP `frame-ancestors`)
- `HDR-005` (CRITICAL): Insecure `Set-Cookie` (missing `HttpOnly`, `Secure`, or `SameSite`)
- `HDR-006` (CRITICAL): Dangerous CORS (`Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true`)
- `HDR-007` (MEDIUM): Missing `Referrer-Policy` or `Permissions-Policy`
- `HDR-008` (MEDIUM): Server/stack version disclosure (`X-Powered-By`, `X-AspNet-Version`, versioned `Server`)

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 80):** GitHub Public Repo (`OnTechnologyCo/csp-headers-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages HTTP Headers & CSP Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro Compliance Pack: scheduled PCI DSS 11.6.1 header-drift diff monitor, QSA ROC evidence PDF exporter, and automated Nginx/Cloudflare Workers/Vercel header generator).
