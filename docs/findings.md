# Detailed Findings (In-Scope: Money Tracker)

All findings below are extracted directly from the **OWASP ZAP 2.17.0** scan against the isolated local instance (`http://localhost/Money Tracker/`). Unrelated browser background hosts captured by the local proxy have been excluded.

---

## High Severity

### 1. SQL Injection — MySQL (`CWE-89`)
- **ZAP Instances:** `11`
- **Affected Endpoints & Parameters:**
  - `POST /process/addTransaction.php` — `amount`, `item`, `type`
  - `POST /process/changePassword.php` — `password`
  - `POST /process/login.php` — `email`, `password`
  - `POST /process/registerUser.php` — `name`, `email`, `password`
- **Root Cause:** Unsanitized user input interpolated directly into MySQL query strings instead of using bound parameters.
- **Impact:** Authentication bypass, unauthorized reading or tampering of user financial transactions, account takeover, and potential full database compromise.
- **Confirmed Evidence:** Manual single-quote input (`'`) triggered an uncaught `mysqli_sql_exception` syntax error on `process/login.php` (also confirming verbose error disclosure).
- **Remediation:** See [`remediation.md#1-parameterized-sql-queries-pdo`](remediation.md#1-parameterized-sql-queries-pdo).

### 2. Path Traversal (`CWE-22`)
- **Severity:** High (Automated Active Scan, Confidence: Low — flagged for manual verification)
- **Affected Endpoint & Parameter:** `POST /process/registerUser.php` — `email`
- **Attack Probe:** `/registerUser.php`
- **Root Cause:** Lack of strict server-side input allowlisting / path sanitization allows directory-traversal probes (`../`) to be passed into downstream handlers.
- **Impact:** If any parameter reaches filesystem operations, attackers can escape the web root and read sensitive application or OS configuration files.
- **Remediation:** See [`remediation.md#2-path-traversal-prevention-fixes-cwe-22-high`](remediation.md#2-path-traversal-prevention-fixes-cwe-22-high).

---

## Medium Severity

### 3. Absence of Anti-CSRF Tokens (`CWE-352`)
- **ZAP Instances:** `5`
- **Affected Pages:** `/dashboard.php`, `/login.php`, `/profile.php`, `/register.php`
- **Impact:** A malicious third-party site could silently submit authenticated requests (e.g., adding fake transactions or modifying profile details) on behalf of a logged-in user.

### 3. Parameter Tampering (`CWE-472`)
- **ZAP Instances:** `4`
- **Affected Endpoints & Parameters:** `/process/registerUser.php`, `/process/updateUser.php` (`name`, `email`, `password`)
- **Impact:** Missing strict server-side validation and authorization checks allow attackers to alter request payloads beyond client-side form constraints.

### 4. Missing Anti-Clickjacking Header (`CWE-1021`)
- **ZAP Instances:** `4`
- **Affected Pages:** `/dashboard.php`, `/login.php`, `/profile.php`, `/register.php`
- **Impact:** Application pages can be embedded inside invisible `<iframe>` overlays to trick users into clicking unintended actions.

### 5. Directory Browsing Enabled (`CWE-548`)
- **ZAP Instances:** `3`
- **Affected Paths:** `/css/`, `/js/`, `/process/`
- **Impact:** Exposes internal file listings, making backend script names and static dependencies trivial to enumerate.

### 6. Hidden / Diagnostic Files Exposed (`CWE-538`)
- **ZAP Instances:** `2`
- **Affected Paths:** `/server-info`, `/server-status`
- **Impact:** Leaks Apache server configuration, loaded modules, active connections, and request metadata to unauthenticated visitors.

### 7. Content Security Policy (CSP) Header Not Set (`CWE-693`)
- **ZAP Scope:** Systemic
- **Impact:** Removes a key browser defense-in-depth layer against Cross-Site Scripting (XSS) and unauthorized external script execution.

### 8. Application Error Disclosure (`CWE-550`)
- **ZAP Instances:** `1` (`/login.php`)
- **Impact:** Verbose stack traces or SQL errors aid attackers in mapping database tables, file paths, and PHP versions.

---

## Low Severity (Hardening Opportunities)

| Alert | CWE | Affected Scope | Risk |
| :--- | :--- | :--- | :--- |
| Cookie without `HttpOnly` flag | `CWE-1004` | `PHPSESSID` on `/login.php` | Session cookie readable via JavaScript if XSS exists |
| Cookie without `SameSite` attribute | `CWE-1275` | `PHPSESSID` on `/login.php` | Increases exposure to cross-site request forgery |
| Missing `X-Content-Type-Options: nosniff` | `CWE-693` | Systemic across app & assets | Enables MIME-sniffing risks in legacy browsers |
| `X-Powered-By` & `Server` version headers | `CWE-497` | Systemic PHP / Apache responses | Assists targeted exploit reconnaissance |
| In-page banner leak (`jquery.3.2.1.min.js`) | `CWE-497` | Frontend library asset | Reveals outdated library version (upgrade recommended) |

---

## Informational Findings (Notable)

- **Suspicious Comments (`CWE-615`):** `js/bootstrap-notify.js` contains developer comments worth stripping in production builds.
- **Session & Auth Discovery:** ZAP correctly identified `/process/login.php` and `PHPSESSID` session handling, confirming authenticated surface coverage.
