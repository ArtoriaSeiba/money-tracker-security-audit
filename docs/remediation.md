# Remediation & Hardening Guide

Defensive code-level fixes mapped directly to the findings in [`findings.md`](findings.md).

---

## 1. Parameterized SQL Queries (`PDO`) — Fixes `CWE-89` (High)

### Before (Vulnerable)
```php
<?php
// Direct string interpolation allows SQL Injection via $_POST['email'] / $_POST['item']
$email = $_POST['email'];
$password = $_POST['password'];
$query = "SELECT id, password_hash FROM users WHERE email = '$email'";
$result = mysqli_query($conn, $query);
```

### After (Hardened)
```php
<?php
declare(strict_types=1);

$pdo = new PDO(
    'mysql:host=127.0.0.1;dbname=money_tracker;charset=utf8mb4',
    $dbUser,
    $dbPass,
    [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // Use native MySQL prepared statements
    ]
);

$email = filter_input(INPUT_POST, 'email', FILTER_VALIDATE_EMAIL);
$password = (string) ($_POST['password'] ?? '');

if (!$email || $password === '') {
    http_response_code(400);
    exit('Invalid credentials format.');
}

$stmt = $pdo->prepare('SELECT id, password_hash FROM users WHERE email = :email LIMIT 1');
$stmt->execute([':email' => $email]);
$user = $stmt->fetch();

if ($user && password_verify($password, $user['password_hash'])) {
    session_regenerate_id(true);
    $_SESSION['user_id'] = (int) $user['id'];
} else {
    http_response_code(401);
    exit('Invalid email or password.');
}
```

Apply the same pattern to `addTransaction.php` (casting `amount` strictly as numeric/positive float and validating `type` against an allowlist like `['income', 'expense']`), `registerUser.php`, and `changePassword.php` (using `password_hash($password, PASSWORD_DEFAULT)`).

---

## 2. Path Traversal Prevention — Fixes `CWE-22` (High)

Never pass raw user input directly into filesystem calls (`include`, `file_get_contents`, `fopen`). Validate strictly against an allowlist or indirect ID map, and verify resolved canonical paths stay inside the intended base directory:

```php
<?php
// Indirect reference map (preferred)
$allowedFiles = [
    1 => 'summary-template.pdf',
    2 => 'tax-guide.pdf',
];

$fileId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if (!$fileId || !isset($allowedFiles[$fileId])) {
    http_response_code(404);
    exit('File not found.');
}

$baseDir  = realpath(__DIR__ . '/../storage/exports');
$fullPath = realpath($baseDir . DIRECTORY_SEPARATOR . basename($allowedFiles[$fileId]));

if ($fullPath === false || strpos($fullPath, $baseDir . DIRECTORY_SEPARATOR) !== 0) {
    http_response_code(403);
    exit('Access denied.');
}
```

---

## 3. Anti-CSRF Synchronizer Tokens — Fixes `CWE-352` (Medium)

```php
<?php
// helpers/csrf.php
function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verify_csrf(): void {
    $submitted = (string) ($_POST['csrf_token'] ?? '');
    $expected  = (string) ($_SESSION['csrf_token'] ?? '');
    if ($expected === '' || !hash_equals($expected, $submitted)) {
        http_response_code(403);
        exit('Invalid CSRF token.');
    }
}
```

Embed inside every state-changing form (`addTransaction`, `changePassword`, `updateUser`, `login`, `register`):
```html
<input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8') ?>">
```

---

## 3. Hardened Session Cookies — Fixes `CWE-1004` & `CWE-1275` (Low)

Call **before** `session_start()`:
```php
<?php
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();
```

---

## 4. Apache & PHP Hardening (`.htaccess` / `php.ini`) — Fixes `CWE-548`, `CWE-538`, `CWE-1021`, `CWE-693`, `CWE-497`

```apache
# Disable directory browsing across /css, /js, /process
Options -Indexes

# Block diagnostic endpoints if accidentally enabled globally
<LocationMatch "^/(server-status|server-info)">
    Require all denied
</LocationMatch>

# Security response headers
<IfModule mod_headers.c>
    Header always set X-Frame-Options "DENY"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';"
    Header always unset X-Powered-By
</IfModule>
```

In `php.ini` (production):
```ini
expose_php = Off
display_errors = Off
log_errors = On
```

In `httpd.conf`:
```apache
ServerTokens Prod
ServerSignature Off
```

---

## 5. Additional Maintenance Checks

- **Upgrade frontend libraries:** Replace outdated `jquery.3.2.1.min.js` (known CVEs in older 3.2.x builds) with a current maintained release or vanilla JS.
- **Re-scan after patching:** Re-run OWASP ZAP against the patched local instance to verify **0 High** and **0 actionable Medium** alerts remain.
