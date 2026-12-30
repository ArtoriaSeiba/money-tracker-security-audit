# Money Tracker — Web Application Security Audit & Hardening

Authorized local dynamic security assessment (DAST) and defensive remediation guide for a **PHP / MySQL / Apache** financial web application (`Money Tracker`), conducted using **OWASP ZAP 2.17.0** (January 2026).

> **Scope & Authorization Notice:** Testing was performed exclusively against a local, isolated academic instance (`http://localhost/Money Tracker/`) for educational and defensive remediation purposes. Raw session databases and noisy browser proxy traffic from unrelated background hosts were excluded from this report.

---

## Executive Summary

| Risk Level | Alert Types (ZAP Report) | In-Scope Highlight |
| :--- | :---: | :--- |
| **High** | `2` | **SQL Injection — MySQL (`CWE-89`)** (11 instances) & **Path Traversal (`CWE-22`)** on `registerUser.php` |
| **Medium** | `8` | Missing Anti-CSRF tokens (`CWE-352`, 5 instances), Parameter Tampering (`CWE-472`), Clickjacking (`CWE-1021`), Directory Browsing (`CWE-548`), Exposed `/server-info` & `/server-status` (`CWE-538`), Missing CSP (`CWE-693`), Error Disclosure (`CWE-550`) |
| **Low** | `12` | Missing `HttpOnly` (`CWE-1004`), `SameSite` (`CWE-1275`), `X-Content-Type-Options` (`CWE-693`), `Server` / `X-Powered-By` banner leaks (`CWE-497`) |
| **Informational** | `8` | Auth & session detection, suspicious JS comments (`CWE-615`), cache/header review |

<p align="center">
  <img src="assets/zap-summary.png" alt="OWASP ZAP Summary of Alerts Donut Chart" width="680" />
</p>

## Target Architecture

- **Web Server:** Apache `2.4.58` (OpenSSL `3.1.3`) via XAMPP `v3.3.0`
- **Backend:** Procedural PHP `8.2.12` (`mysqli` extension)
- **Database:** MySQL / MariaDB (`mt` schema storing user credentials & transactions)
- **Frontend:** HTML5 + Bootstrap 5 responsive UI
- **Methodology:** Hybrid **manual exploration** (OWASP ZAP HUD, single-quote & `../` payloads) + **automated spider & active scan** (OWASP ZAP `2.17.0`).

## Assessment Methodology

```mermaid
flowchart LR
  A["1. Local Lab Setup\n(PHP · MySQL · Apache)"] --> B["2. Crawl & Spider\n(OWASP ZAP 2.17.0)"]
  B --> C["3. Active & Passive Scan\n(Filtered to Target Scope)"]
  C --> D["4. Triage & CWE Mapping\n(Remove Proxy Noise)"]
  D --> E["5. Code-Level Hardening\n(PDO · CSRF · Headers)"]
```

1. **Scope Filtering:** Background browser telemetry hosts captured by the local proxy (e.g., OS/browser update endpoints) were stripped so triage focuses strictly on `Money Tracker` application endpoints.
2. **Prioritization:** Findings were triaged by exploitability and impact on user financial data (`CWE-89` SQL Injection first, followed by state-changing `CWE-352` CSRF and Apache exposure).
3. **Defense-in-Depth:** Every high/medium finding maps to concrete, copy-ready remediations in PHP, MySQL, and Apache configuration.

## Repository Contents

- [`docs/findings.md`](docs/findings.md) — Detailed in-scope vulnerability inventory with CWE IDs, affected endpoints, vulnerable parameters, and impact.
- [`docs/remediation.md`](docs/remediation.md) — Before/after PHP & Apache hardening code (PDO prepared statements, CSRF synchronizer tokens, hardened session cookies, and security headers).
- [`assets/zap-summary.png`](assets/zap-summary.png) — Sanitized OWASP ZAP 2.17.0 alert summary chart.

## Key Takeaways

- **Eliminate string-concatenated SQL:** Switching all form handlers to `PDO` parameterized queries removes the root cause of all `11` SQL Injection instances in one architectural change.
- **Protect state-changing routes:** Financial forms (`addTransaction.php`, `changePassword.php`, `updateUser.php`) require server-verified CSRF tokens and `SameSite=Lax` + `HttpOnly` session cookies.
- **Harden Apache defaults:** Disabling `Indexes`, blocking `/server-info` & `/server-status`, suppressing PHP/Apache version headers, and adding `CSP` / `X-Frame-Options` / `X-Content-Type-Options` closes the majority of Medium/Low exposure.

---

*Author: Muhammad Irfan Niesa Razis · [bypan.my](https://bypan.my) · [github.com/ArtoriaSeiba](https://github.com/ArtoriaSeiba)*
