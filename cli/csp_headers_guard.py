#!/usr/bin/env python3
"""CSP & Headers Guard — Zero-Dependency OWASP Secure Headers & PCI DSS 4.0 (11.6.1) Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def parse_raw_headers(raw_text: str) -> Dict[str, List[str]]:
    headers: Dict[str, List[str]] = {}
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.upper().startswith("HTTP/") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key:
            headers.setdefault(key, []).append(val)
    return headers


def audit_headers(raw_text: str) -> Dict[str, Any]:
    hdrs = parse_raw_headers(raw_text)
    findings: List[Finding] = []

    def first(name: str) -> str:
        vals = hdrs.get(name, [])
        return vals[0] if vals else ""

    # HDR-001: Content-Security-Policy
    csp = first("content-security-policy")
    if not csp:
        findings.append(
            Finding(
                rule_id="HDR-001",
                severity="CRITICAL",
                category="CSP / PCI DSS 6.4.3",
                message="Missing Content-Security-Policy (CSP) header.",
                remediation="Add a strict CSP header (e.g., default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none').",
            )
        )
    else:
        csp_lower = csp.lower()
        bad_tokens = []
        if "'unsafe-inline'" in csp_lower:
            bad_tokens.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            bad_tokens.append("'unsafe-eval'")
        if re.search(r"(script-src|default-src)[^;]*(\s\*(\s|;|$))", csp_lower):
            bad_tokens.append("wildcard '*'")
        if bad_tokens:
            findings.append(
                Finding(
                    rule_id="HDR-001",
                    severity="CRITICAL",
                    category="CSP / PCI DSS 6.4.3",
                    message=f"Weak Content-Security-Policy allows {', '.join(bad_tokens)}.",
                    remediation="Replace unsafe-inline/unsafe-eval/wildcards with cryptographic nonces or SHA-256 hashes.",
                )
            )

    # HDR-002: Strict-Transport-Security (HSTS)
    hsts = first("strict-transport-security")
    if not hsts:
        findings.append(
            Finding(
                rule_id="HDR-002",
                severity="HIGH",
                category="Transport Security",
                message="Missing Strict-Transport-Security (HSTS) header.",
                remediation="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.",
            )
        )
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        max_age = int(m.group(1)) if m else 0
        if max_age < 31536000 or "includesubdomains" not in hsts.lower():
            findings.append(
                Finding(
                    rule_id="HDR-002",
                    severity="HIGH",
                    category="Transport Security",
                    message=f"Weak HSTS policy (max-age={max_age}, includeSubDomains={'yes' if 'includesubdomains' in hsts.lower() else 'no'}).",
                    remediation="Use max-age >= 31536000 (1 year) with includeSubDomains.",
                )
            )

    # HDR-003: X-Content-Type-Options
    if first("x-content-type-options").lower() != "nosniff":
        findings.append(
            Finding(
                rule_id="HDR-003",
                severity="HIGH",
                category="MIME Sniffing",
                message="Missing or invalid 'X-Content-Type-Options: nosniff' header.",
                remediation="Set 'X-Content-Type-Options: nosniff' on all responses.",
            )
        )

    # HDR-004: Clickjacking protection
    xfo = first("x-frame-options").upper()
    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if xfo not in {"DENY", "SAMEORIGIN"} and not has_frame_ancestors:
        findings.append(
            Finding(
                rule_id="HDR-004",
                severity="HIGH",
                category="Clickjacking",
                message="Missing clickjacking defense (neither X-Frame-Options DENY/SAMEORIGIN nor CSP frame-ancestors).",
                remediation="Add 'frame-ancestors \"none\"' to CSP and 'X-Frame-Options: DENY'.",
            )
        )

    # HDR-005: Set-Cookie security flags
    cookies = hdrs.get("set-cookie", [])
    weak_cookies = 0
    for c in cookies:
        cl = c.lower()
        if "httponly" not in cl or "secure" not in cl or "samesite=" not in cl:
            weak_cookies += 1
    if weak_cookies > 0:
        findings.append(
            Finding(
                rule_id="HDR-005",
                severity="CRITICAL",
                category="Session Cookie Security",
                message=f"{weak_cookies} Set-Cookie header(s) missing HttpOnly, Secure, or SameSite attributes.",
                remediation="Add 'Secure; HttpOnly; SameSite=Lax' (or Strict) to all session cookies.",
            )
        )

    # HDR-006: Dangerous CORS
    acao = first("access-control-allow-origin")
    acac = first("access-control-allow-credentials").lower()
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                rule_id="HDR-006",
                severity="CRITICAL",
                category="CORS Policy",
                message="Critical CORS misconfiguration: Access-Control-Allow-Origin '*' combined with Allow-Credentials 'true'.",
                remediation="Allowlist explicit trusted origins instead of '*' when credentials are enabled.",
            )
        )

    # HDR-007: Referrer-Policy & Permissions-Policy
    if not first("referrer-policy") or not first("permissions-policy"):
        missing = []
        if not first("referrer-policy"):
            missing.append("Referrer-Policy")
        if not first("permissions-policy"):
            missing.append("Permissions-Policy")
        findings.append(
            Finding(
                rule_id="HDR-007",
                severity="MEDIUM",
                category="Privacy & Hardening",
                message=f"Missing hardening header(s): {', '.join(missing)}.",
                remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' and 'Permissions-Policy: geolocation=(), camera=(), microphone=()'.",
            )
        )

    # HDR-008: Server / Stack version disclosure
    server = first("server")
    leaks = []
    if first("x-powered-by"):
        leaks.append("X-Powered-By")
    if first("x-aspnet-version"):
        leaks.append("X-AspNet-Version")
    if server and re.search(r"/\d+\.\d+", server):
        leaks.append(f"Server ({server})")
    if leaks:
        findings.append(
            Finding(
                rule_id="HDR-008",
                severity="MEDIUM",
                category="Information Disclosure",
                message=f"Server/framework version exposed via: {', '.join(leaks)}.",
                remediation="Strip X-Powered-By/X-AspNet-Version and disable Server version tokens (e.g., nginx 'server_tokens off;').",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "VULNERABLE"

    return {
        "headerCount": sum(len(v) for v in hdrs.values()),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CSP & Headers Guard — OWASP Secure Headers & PCI DSS 4.0 (11.6.1) HTTP Header Auditor"
    )
    parser.add_argument("headers_file", help="Path to raw HTTP headers file (e.g., curl -I output)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.headers_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    raw = path.read_text(encoding="utf-8-sig")
    report = audit_headers(raw)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"CSP & Headers Guard — {path.name}")
        print(f"Headers: {report['headerCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: All OWASP Secure Headers & PCI DSS 4.0 (11.6.1) checks satisfied.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
