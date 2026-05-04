# Legacy PHP Security Scanner

[![PHP](https://img.shields.io/badge/PHP-8.x-777BB4?logo=php)](https://php.net)
[![Tests](https://img.shields.io/badge/Tests-Pest-green)](https://pestphp.com)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

**Static analysis security scanner for legacy PHP codebases.**

Detects critical security vulnerabilities in old PHP code: SQL injection vectors, unsafe `unserialize()`, `eval()` with user input, old password hashing, `register_globals` reliance, and more. Generates prioritized remediation reports for management and development teams.

---

## 🎯 Why This Tool?

Thousands of production PHP applications run code written 10-20 years ago. Common issues:
- 🔴 `mysql_*` functions with unsanitized input → **SQL injection**
- 🔴 `unserialize($_GET/$_POST)` → **Remote Code Execution**
- 🔴 `eval($user_input)` → **Code Injection**
- 🔴 `md5($password)` → **Broken authentication**
- 🟡 `extract($_GET)` → **Variable injection**
- 🟡 `register_globals` patterns → **Security bypass**

This scanner finds them all and generates a prioritized action plan.

---

## 🚀 Quick Start

```bash
# Install
composer require neuraldev/legacy-php-security-scanner --dev

# Scan a codebase
vendor/bin/php-security scan /path/to/legacy-app

# Generate HTML report for management
vendor/bin/php-security scan /path/to/legacy-app --report security-report.html

# Scan with critical severity only
vendor/bin/php-security scan /path/to/legacy-app --min-severity critical
```

---

## 🔍 Detection Rules

| Severity | Rule | Risk |
|----------|------|------|
| 🔴 **CRITICAL** | `unserialize()` on user input | RCE |
| 🔴 **CRITICAL** | `eval()` with user input | Code Injection |
| 🔴 **CRITICAL** | `preg_replace()` `/e` modifier | Code Injection |
| 🔴 **HIGH** | `mysql_*` + unsanitized input | SQL Injection |
| 🔴 **HIGH** | `md5()` / `sha1()` for passwords | Auth Bypass |
| 🟡 **MEDIUM** | `extract()` on `$_GET`/`$_POST` | Variable Injection |
| 🟡 **MEDIUM** | `register_globals` patterns | Security Bypass |
| 🟢 **LOW** | PHP version < 8.0 | EOL Software |
| 🟢 **LOW** | Missing `error_reporting()` | Info Disclosure |

---

## 📋 Report Example

The HTML report is styled like GitHub issues with severity badges:

```
🔍 Legacy PHP Security Scan Report
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📊 Summary
  Files scanned:    47
  Issues found:     23
  Critical:         3
  High:             8
  Medium:           7
  Low:              5

🔴 CRITICAL
  src/login.php:142  — unserialize() on $_GET['data'] → RCE risk
  src/admin.php:89   — eval() with $_POST input → Code injection

🔴 HIGH
  src/db.php:45      — mysql_query() with unsanitized input → SQLi
  src/users.php:67   — md5() used for password hashing
```

---

## 📁 Structure

```
legacy-php-security-scanner/
├── src/
│   ├── Rules/          # Detection rules for each vulnerability type
│   ├── Report/         # Report generators (HTML, JSON, CLI)
│   └── Command/        # Symfony Console commands
├── tests/
│   ├── Rules/          # Tests for each detection rule
│   └── fixtures/       # Vulnerable code samples for testing
├── .github/workflows/
├── Makefile
├── composer.json
└── README.md
```

---

## 🤝 Related Projects

| Project | Description |
|---------|-------------|
| [php-rpg-bridge](https://github.com/joalvarezweingartt/php-rpg-bridge) | PHP ↔ RPG/IBM i integration |
| [mysql-to-pdo-migrator](https://github.com/joalvarezweingartt/mysql-to-pdo-migrator) | Automatic mysql_* to PDO migration |

---

## 👤 Author

**Joshua** — Senior PHP Developer
- Neuraldev LLC (Florida, USA)
- GitHub: [@joalvarezweingartt](https://github.com/joalvarezweingartt)
- Email: joalvarezweingartt@gmail.com
