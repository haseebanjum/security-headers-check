# security-headers-check

Grade the security headers of sites you own, and get the exact fix for
every one that's missing. One ordinary HTTPS request per site, standard
library only, nothing to install.

Defensive use only: point it at your own sites, or a client's with
permission. It reads response headers the way a browser does. No probing,
no payloads.

## Usage

```bash
python3 security_headers_check.py example.com yoursite.com
python3 security_headers_check.py --markdown yoursite.com > scorecard.md
python3 security_headers_check.py --json yoursite.com
```

```
https://yoursite.com/  —  grade F (0/100)
  [MISS] Strict-Transport-Security
         fix: Strict-Transport-Security: max-age=31536000; includeSubDomains
  [MISS] Content-Security-Policy
         fix: Content-Security-Policy: default-src 'self'; frame-ancestors 'self'
  ...
```

Exit code is 0 when every site grades B or better, 1 otherwise, so it can
gate a deploy in CI.

## What it checks

| Header | Weight | Why |
| --- | ---: | --- |
| Strict-Transport-Security | 25 | Forces HTTPS, blocks downgrade attacks |
| Content-Security-Policy | 25 | Limits where scripts may load from, blunts XSS |
| X-Content-Type-Options | 15 | Stops MIME-type guessing |
| X-Frame-Options | 15 | Stops clickjacking (CSP `frame-ancestors` also counts) |
| Referrer-Policy | 10 | Limits URL leakage to linked sites |
| Permissions-Policy | 10 | Switches off unused browser features |

Two details it gets right that simple checkers miss: a
`Content-Security-Policy-Report-Only` header does **not** count, because
report-only mode enforces nothing, and a short HSTS `max-age` is flagged
even though the header is present.

## Applying the fixes

- **Cloudflare:** Rules → Transform Rules → Modify Response Header, one
  rule setting all six headers. Or a Worker that adds them.
- **nginx:** `add_header` lines in the server block (remember: `add_header`
  in a location block drops the server-level ones).
- **Apache:** `Header always set ...` with `mod_headers` enabled.
- **WordPress:** the same server or Cloudflare route beats a plugin; one
  less thing to update.

Start CSP in report-only mode, watch what breaks, then enforce. A CSP
that's too strict on day one will break embeds, fonts, and analytics.

## Tests

```bash
python3 -m unittest discover tests
```

MIT licensed.
