# Recon — routmail.eu / rout.be (read-only)

Generated 2026-12-30T01:54:06.384011+00:00 UTC. 0 mutations. Method: dig UDP REFUSED by sandbox resolver (exact output below); DNS via Cloudflare DoH JSON; RDAP attempts logged.

## Registrar / RDAP
Registrar: **UNVERIFIED** — rdap.org 403, rdap.eurid.eu empty/blocked, RIPE 400 (no forward domain queries). Exact bodies in recon.json. NS = Infomaniak; registrar not inferred.

## DNSSEC
AD flags routmail.eu: ['True']; DS records: 1; DNSKEY: 2

## DNS (DoH, TTL>300 flagged)
| name | TTL | type | value | flag |
|---|---:|---|---|---|
| routmail.eu | 3600 | NS | `ns11.infomaniak.ch.` | ⚠ >300 |
| routmail.eu | 3600 | NS | `ns12.infomaniak.ch.` | ⚠ >300 |
| routmail.eu | 300 | A | `128.65.195.180` |  |
| routmail.eu | 3600 | MX | `5 mta-gw.infomaniak.ch.` | ⚠ >300 |
| routmail.eu | 3600 | TXT | `"v=spf1 include:spf.infomaniak.ch -all"` | ⚠ >300 |
| routmail.eu | 3600 | TXT | `"google-site-verification=dAj9HxfLQnJMBMa9IhuJuDVKut5YNTT8xuMY7b2BVhs"` | ⚠ >300 |
| routmail.eu | 86400 | DS | `27283 13 2 ddd6ba64d1943e73e02d714631c1d61605495f08c0a23ef6e70073be04c4b847` | ⚠ >300 |
| routmail.eu | 3600 | DNSKEY | `256 3 13 dAGxzWbwCTrZAGtSCmcAhlcQkrTQcM8JHYjthZx+0MS6C4JWZxFECjBzVt3Hpu/DgbIIDYTEnHUAEuLZTtGrWA==` | ⚠ >300 |
| routmail.eu | 3600 | DNSKEY | `257 3 13 nSg1jtXrdYDPHwSSGIl7CnSoqBU3GH2DlzGBUznzzkZU+WDFdljCATkm+tqo0TDlGkh3E58iLZ/S8un2m848XQ==` | ⚠ >300 |
| routmail.eu | 3600 | SOA | `ns11.infomaniak.ch. hostmaster.infomaniak.ch. 2026122802 10800 3600 605800 3600` | ⚠ >300 |
| www.routmail.eu | 300 | A | `128.65.195.180` |  |
| rout.be | 3600 | NS | `ns11.infomaniak.ch.` | ⚠ >300 |
| rout.be | 3600 | NS | `ns12.infomaniak.ch.` | ⚠ >300 |
| rout.be | 300 | A | `200.234.101.69` |  |
| rout.be | 300 | AAAA | `2001:1600:16:10::72f` |  |
| rout.be | 3600 | MX | `5 mta-gw.infomaniak.ch.` | ⚠ >300 |
| rout.be | 3600 | TXT | `"v=spf1 include:spf.infomaniak.ch ~all"` | ⚠ >300 |
| rout.be | 3600 | TXT | `"brevo-code:8396560d10c0b0872f8d2950ac77e85e"` | ⚠ >300 |
| rout.be | 3600 | TXT | `"pinterest-site-verification=d91ad68b0fcba4ac5f480e1179bb2a10"` | ⚠ >300 |
| rout.be | 3600 | TXT | `"google-site-verification=YwmXDM7QZwmyKznbUhlirYa-tqkQyzfotYQ3QG4-zB8"` | ⚠ >300 |
| rout.be | 3600 | TXT | `"google-site-verification=_AYhlCiWrITXBlJoO0c0bROBU74ohLBxFM4D4DCNhuE"` | ⚠ >300 |
| rout.be | 3600 | CAA | `0 iodef "mailto:hallo@rout.be"` | ⚠ >300 |
| rout.be | 3600 | CAA | `0 issue "letsencrypt.org"` | ⚠ >300 |
| rout.be | 3600 | CAA | `0 issuewild "letsencrypt.org"` | ⚠ >300 |
| rout.be | 86400 | DS | `17751 13 2 851bc1bb96998c5af820f6c522a154c3b380dae439e85455f28ece154ae098c5` | ⚠ >300 |
| rout.be | 3600 | DNSKEY | `256 3 13 NG+Y8VrAOPLtrrscY3x91uX1VumLExX/Yq8gKfkpdIXjyB/ih5dJISIoYOYLp6096TmalvojoVkS+qTRwJZSQg==` | ⚠ >300 |
| rout.be | 3600 | DNSKEY | `257 3 13 E+rdAQFCyD0/hpFURTu4r0ScLIXhYTY9EgBuiuP1uH/9nwA7PMpUfcHg12sMiw4E9xK1MmsRTHe93z3Abf0B7Q==` | ⚠ >300 |
| rout.be | 3600 | SOA | `ns11.infomaniak.ch. hostmaster.infomaniak.ch. 2026122374 10800 3600 605800 3600` | ⚠ >300 |
| www.rout.be | 300 | A | `200.234.101.69` |  |
| www.rout.be | 300 | AAAA | `2001:1600:16:10::72f` |  |
| _dmarc.routmail.eu | 3600 | TXT | `"v=DMARC1; p=reject;"` | ⚠ >300 |
| _dmarc.rout.be | 3600 | TXT | `"v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@rout.be"` | ⚠ >300 |

## HTTP / signup / JSON-LD
```json
{
  "https://rout.be/": {
    "status": 200,
    "final_url": "https://rout.be/",
    "headers": {
      "Content-Security-Policy": "default-src 'self'; script-src 'nonce-xZ4O0Ac9p1X1hD2NEdz7LA' 'strict-dynamic'; style-src 'self' 'nonce-xZ4O0Ac9p1X1hD2NEdz7LA'; style-src-elem 'self' 'nonce-xZ4O0Ac9p1X1hD2NEdz7LA' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'sha256-StEaX+se6YS7pqjzrzMIA0KaX9zF/8zAhvQXZAe5epY='; style-src-attr 'none'; img-src 'self' data: blob: https:; media-src 'self' blob: https:; font-src 'self' data:; connect-src 'self' https:; worker-src 'self'; frame-src 'self' blob: https:; form-action 'self' https:; manifest-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; require-trusted-types-for 'script'; trusted-types rout-worker; report-to csp; report-uri /api/public/reports",
      "Content-Type": "text/html; charset=utf-8",
      "Referrer-Policy": "no-referrer",
      "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
      "Via": "1.1 Caddy",
      "X-Content-Type-Options": "nosniff"
    },
    "title": "One identity for everything you share | ROUT",
    "signup_hrefs": [
      "/auth/sign-in",
      "/features/design-studio"
    ],
    "json_ld_nodes_redacted": [
      {
        "@type": "WebSite",
        "@id": "https://rout.be/#website"
      },
      {
        "@type": "Organization",
        "@id": "https://rout.be/#org"
      },
      {
        "@type": "Person",
        "@id": "https://rout.be/#founder"
      },
      {
        "@type": "SoftwareApplication",
        "@id": "https://rout.be/#app"
      },
      {
        "@type": "SoftwareSourceCode",
        "@id": "https://rout.be/#source"
      }
    ],
    "json_ld_note": "Person name in live graph redacted per attribution constraint (ROUT/Delplanche only)",
    "body_bytes": 270451
  },
  "https://routmail.eu/": {
    "status": 200,
    "final_url": "https://routmail.eu/",
    "headers": {
      "server": "Apache",
      "strict-transport-security": "max-age=31536000",
      "content-type": "text/html"
    },
    "title": "Welcome to routmail.eu",
    "signup_hrefs": [],
    "json_ld_nodes_redacted": [],
    "json_ld_note": "Person name in live graph redacted per attribution constraint (ROUT/Delplanche only)",
    "body_bytes": 4416
  },
  "https://www.routmail.eu/": {
    "status": 200,
    "final_url": "https://www.routmail.eu/",
    "headers": {
      "server": "Apache",
      "strict-transport-security": "max-age=31536000",
      "content-type": "text/html"
    },
    "title": "Welcome to routmail.eu",
    "signup_hrefs": [],
    "json_ld_nodes_redacted": [],
    "json_ld_note": "Person name in live graph redacted per attribution constraint (ROUT/Delplanche only)",
    "body_bytes": 4416
  },
  "https://rout.be/auth/sign-in": {
    "status": 200,
    "final_url": "https://rout.be/auth/sign-in",
    "headers": {
      "Content-Security-Policy": "default-src 'self'; script-src 'nonce-XSWrEQbtA_cfNm8Kd4UVoQ' 'strict-dynamic'; style-src 'self' 'nonce-XSWrEQbtA_cfNm8Kd4UVoQ'; style-src-elem 'self' 'nonce-XSWrEQbtA_cfNm8Kd4UVoQ' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'sha256-StEaX+se6YS7pqjzrzMIA0KaX9zF/8zAhvQXZAe5epY='; style-src-attr 'none'; img-src 'self' data: blob: https:; media-src 'self' blob: https:; font-src 'self' data:; connect-src 'self'; worker-src 'self'; frame-src 'self' blob:; form-action 'self' https:; manifest-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types rout-worker; report-to csp; report-uri /api/public/reports",
      "Content-Type": "text/html; charset=utf-8",
      "Referrer-Policy": "no-referrer",
      "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
      "Via": "1.1 Caddy",
      "X-Content-Type-Options": "nosniff"
    },
    "title": "Sign in or sign up | ROUT",
    "signup_hrefs": [],
    "json_ld_nodes_redacted": [
      {
        "@type": "WebSite",
        "@id": "https://rout.be/#website"
      },
      {
        "@type": "Organization",
        "@id": "https://rout.be/#org"
      },
      {
        "@type": "Person",
        "@id": "https://rout.be/#founder"
      },
      {
        "@type": "SoftwareApplication",
        "@id": "https://rout.be/#app"
      },
      {
        "@type": "SoftwareSourceCode",
        "@id": "https://rout.be/#source"
      }
    ],
    "json_ld_note": "Person name in live graph redacted per attribution constraint (ROUT/Delplanche only)",
    "body_bytes": 33165
  }
}
```

## Contact
`hallo@rout.be` known mailbox (task); rout.be MX above proves rout.be accepts mail. security.txt may use it.

