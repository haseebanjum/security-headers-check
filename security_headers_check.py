#!/usr/bin/env python3
"""Grade the security headers of sites you own, and print the fixes.

Defensive use only: point it at your own sites (or a client's, with
permission). It makes one ordinary HTTPS request per URL and reads the
response headers. No probing, no payloads, nothing a browser wouldn't do.

Usage:
    python3 security_headers_check.py example.com heuser.edu.pk
    python3 security_headers_check.py --markdown example.com > scorecard.md
    python3 security_headers_check.py --json example.com

Exit code is 0 when every site grades B or better, 1 otherwise, so it can
gate a deploy in CI.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

USER_AGENT = "security-headers-check/1.0 (+https://github.com/haseebanjum/security-headers-check)"

# Each check: header name, weight, what "good" looks like, and the fix.
CHECKS = [
    {
        "header": "Strict-Transport-Security",
        "weight": 25,
        "why": "Forces browsers to use HTTPS, so a network attacker cannot downgrade the connection.",
        "fix": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    {
        "header": "Content-Security-Policy",
        "weight": 25,
        "why": "Limits where scripts and other resources may load from, blunting XSS impact.",
        "fix": "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'",
    },
    {
        "header": "X-Content-Type-Options",
        "weight": 15,
        "why": "Stops browsers guessing a file's type, which can turn an upload into a script.",
        "fix": "X-Content-Type-Options: nosniff",
    },
    {
        "header": "X-Frame-Options",
        "weight": 15,
        "why": "Stops other sites framing yours for clickjacking. CSP frame-ancestors also counts.",
        "fix": "X-Frame-Options: SAMEORIGIN",
    },
    {
        "header": "Referrer-Policy",
        "weight": 10,
        "why": "Controls how much of your URL leaks to sites you link to.",
        "fix": "Referrer-Policy: strict-origin-when-cross-origin",
    },
    {
        "header": "Permissions-Policy",
        "weight": 10,
        "why": "Switches off browser features you do not use, like camera and geolocation.",
        "fix": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
]


def fetch_headers(url):
    """One GET request; returns (status, headers-as-lowercase-dict, final_url)."""
    if "://" not in url:
        url = "https://" + url
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.url
    except urllib.error.HTTPError as error:
        # A 4xx/5xx still carries headers worth grading.
        return error.code, {k.lower(): v for k, v in error.headers.items()}, error.url


def grade_site(url, headers):
    """Score one site's headers. Pure function, so it is easy to test."""
    results = []
    score = 0
    csp = headers.get("content-security-policy", "")
    for check in CHECKS:
        value = headers.get(check["header"].lower())
        note = ""
        if check["header"] == "X-Frame-Options" and not value and "frame-ancestors" in csp:
            value, note = "(via CSP frame-ancestors)", "covered by CSP"
        if check["header"] == "Content-Security-Policy" and not value:
            if headers.get("content-security-policy-report-only"):
                note = "report-only mode does not enforce anything"
        if check["header"] == "Strict-Transport-Security" and value:
            if "max-age=" in value:
                try:
                    max_age = int(value.split("max-age=")[1].split(";")[0].strip())
                    if max_age < 15768000:  # under six months
                        note = f"max-age is only {max_age}s; a year is the usual target"
                except ValueError:
                    note = "could not parse max-age"
        present = bool(value)
        if present:
            score += check["weight"]
        results.append({**check, "present": present, "value": value, "note": note})
    letter = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 50 else "D" if score >= 25 else "F"
    return {"url": url, "score": score, "grade": letter, "checks": results}


def render_text(report):
    lines = [f"{report['url']}  —  grade {report['grade']} ({report['score']}/100)"]
    for check in report["checks"]:
        mark = "ok  " if check["present"] else "MISS"
        line = f"  [{mark}] {check['header']}"
        if check["note"]:
            line += f"  ({check['note']})"
        lines.append(line)
        if not check["present"]:
            lines.append(f"         fix: {check['fix']}")
    return "\n".join(lines)


def render_markdown(reports):
    lines = ["# Security headers scorecard", ""]
    for report in reports:
        lines += [f"## {report['url']} — grade {report['grade']} ({report['score']}/100)", "",
                  "| Header | Status | Fix |", "| --- | --- | --- |"]
        for check in report["checks"]:
            status = "present" if check["present"] else "**missing**"
            if check["note"]:
                status += f" ({check['note']})"
            fix = "" if check["present"] else f"`{check['fix']}`"
            lines.append(f"| {check['header']} | {status} | {fix} |")
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("urls", nargs="+", help="sites to check (your own, or a client's with permission)")
    parser.add_argument("--markdown", action="store_true", help="print a markdown scorecard")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    reports = []
    for url in args.urls:
        try:
            status, headers, final_url = fetch_headers(url)
        except Exception as error:  # DNS, TLS, timeout: report, don't crash the batch
            print(f"{url}: could not fetch ({error})", file=sys.stderr)
            reports.append({"url": url, "score": 0, "grade": "F", "checks": [], "error": str(error)})
            continue
        report = grade_site(final_url, headers)
        report["status"] = status
        reports.append(report)

    if args.json:
        print(json.dumps(reports, indent=2))
    elif args.markdown:
        print(render_markdown([r for r in reports if r["checks"]]))
    else:
        print("\n\n".join(render_text(r) for r in reports if r["checks"]))

    return 0 if all(r["grade"] in ("A", "B") for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
