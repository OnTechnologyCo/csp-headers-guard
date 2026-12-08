# CSP & Headers Guard

**Zero-Dependency OWASP Secure Headers & PCI DSS v4.0 (6.4.3 / 11.6.1) HTTP Response Header + CSP / CORS / Cookie Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/csp-headers-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/csp-headers-guard/releases/tag/v1.0.0

## Why CSP & Headers Guard?
PCI DSS v4.0 Requirements 6.4.3 & 11.6.1 and OWASP Secure Headers guidelines require strict `Content-Security-Policy`, `Strict-Transport-Security`, cookie flags, and CORS policies on web apps and payment pages. `csp-headers-guard` audits raw HTTP response headers (`curl -I` output) in milliseconds with zero dependencies.

## 8 OWASP / PCI DSS 4.0 Header Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `HDR-001` | CRITICAL | CSP / PCI DSS 6.4.3 | Missing CSP or `'unsafe-inline'` / `'unsafe-eval'` / wildcard `*` |
| `HDR-002` | HIGH | Transport Security | Missing or weak HSTS (`max-age < 31536000` or no `includeSubDomains`) |
| `HDR-003` | HIGH | MIME Sniffing | Missing `X-Content-Type-Options: nosniff` |
| `HDR-004` | HIGH | Clickjacking | Missing `X-Frame-Options` and CSP `frame-ancestors` |
| `HDR-005` | CRITICAL | Session Cookies | `Set-Cookie` missing `HttpOnly`, `Secure`, or `SameSite` |
| `HDR-006` | CRITICAL | CORS Policy | `Access-Control-Allow-Origin: *` + `Allow-Credentials: true` |
| `HDR-007` | MEDIUM | Privacy & Hardening | Missing `Referrer-Policy` or `Permissions-Policy` |
| `HDR-008` | MEDIUM | Info Disclosure | Versioned `Server`, `X-Powered-By`, or `X-AspNet-Version` |

## Quickstart (CLI)
```bash
python cli/csp_headers_guard.py samples/hardened_headers.txt
python cli/csp_headers_guard.py samples/vulnerable_headers.txt --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
