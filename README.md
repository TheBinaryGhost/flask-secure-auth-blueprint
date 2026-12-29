# Flask Secure Authentication Blueprint

A defense-in-depth Python/Flask user registration and authentication blueprint implementing mandatory **TOTP 2FA**, **AES-256-GCM encrypted MFA secrets**, **password policy & reuse history**, **CSRF protection**, **account lockout**, **image CAPTCHA**, **hardened browser security headers**, and **audit event logging**—mapped to **OWASP ASVS v4.0**, **NIST SP 800-63B**, and **ISO/IEC 27001:2022 Annex A**.

---

## Screenshots & Authentication Flow

| Landing | Registration (Step 1: Policy + CAPTCHA) | Mandatory 2FA Setup (Step 2) |
| --- | --- | --- |
| ![Landing](docs/screenshots/01-landing.png) | ![Register](docs/screenshots/02-register.png) | ![2FA Setup](docs/screenshots/03-register-2fa.png) |

| Sign In | 2FA Verification | Authenticated Dashboard |
| --- | --- | --- |
| ![Login](docs/screenshots/04-login.png) | ![2FA Verify](docs/screenshots/05-twofa-verify.png) | ![Dashboard](docs/screenshots/06-dashboard.png) |

Full end-to-end authentication, lockout, recovery, and rotation flow: [docs/auth-flow-diagram.png](docs/auth-flow-diagram.png).

---

## Architecture Overview

Three-layer separation of concerns isolating untrusted client input, security enforcement logic, and parameterized persistence:

```mermaid
flowchart TD
    U["Browser Client"] -->|HTTPS / TLS| P["Presentation Layer<br/>Jinja2 Auto-Escaped Templates + CSRF Token"]
    P --> A["Application Layer (app.py)<br/>CAPTCHA -> Password Policy -> Lockout -> TOTP 2FA -> Security Headers"]
    A --> K["Crypto Helpers<br/>Werkzeug Password Hash + AES-256-GCM TOTP Secret Encryption"]
    A --> D["Data Access Layer (database.py)<br/>Parameterized SQLite Queries"]
    D --> T1["users"]
    D --> T2["password_history"]
    D --> T3["auth_events"]
```

---

## Implemented Security Controls

| Control Domain | Implementation Summary | Source Reference |
| --- | --- | --- |
| Mandatory TOTP 2FA | Account creation blocked until user scans QR and verifies valid TOTP code (`pyotp`, `valid_window=1`); enforced on login and password reset | `app.py` (`/register/2fa`, `/2fa/verify`, `/forgot_password`) |
| 2FA Secret Encryption | Base32 TOTP seeds encrypted at rest with `AESGCM` (AES-256-GCM, 12-byte random nonce, `enc:` prefix) via `APP_AES256_KEY` | `app.py` (`encrypt_secret`, `decrypt_secret`) |
| Password Hashing | Salted hashing via `werkzeug.security.generate_password_hash` / `check_password_hash` | `app.py` |
| Password Policy & History | Min 12 chars, upper/lower/digit/special; blocks reuse across all recorded hashes in `password_history`; 30-day rotation trigger | `app.py` (`valid_password_policy`, `is_password_reused`, `PASSWORD_MAX_AGE_DAYS`) |
| Bot / Abuse Protection | Dynamic session-bound 6-char image CAPTCHA (`captcha.image.ImageCaptcha`) on register, login, and password reset with `no-store` cache header | `app.py` (`/captcha_image`) |
| Brute-Force Lockout | DB-backed account lock for 60s after 5 failed password attempts; session-backed 30s login block after 5 failed 2FA attempts | `app.py` (`FAILED_LOGIN_THRESHOLD`, `LOCK_DURATION_SECONDS`) |
| CSRF Protection | Per-session `secrets.token_urlsafe(32)` token validated on every non-static `POST` via form field or `X-CSRF-Token` header | `app.py` (`enforce_security_controls`) |
| SQL Injection Prevention | Parameterized SQLite queries (`?` placeholders) across auth, profile, history, and audit writes | `app.py`, `database.py` |
| XSS & Browser Hardening | Jinja2 auto-escaping + `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` (on HTTPS) | `app.py` (`add_security_headers`) |
| Session Hardening | `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = 'Lax'`, `SESSION_COOKIE_SECURE = True` when `FLASK_ENV=production` | `app.py` |
| Audit Logging | Auth lifecycle events (`LOGIN_FAIL`, `LOGIN_LOCKOUT`, `LOGIN_SUCCESS`, `REGISTER_SUCCESS`, `TWOFA_ENABLED`, `RESET_*`, `PASSWORD_*`) logged to `auth_events` with retry on lock | `app.py` (`log_auth_event`) |

---

## Compact Compliance Mapping Summary

Full control-by-control matrix and gap analysis: [CONTROLS_MAPPING.md](CONTROLS_MAPPING.md).

| Control Area | OWASP ASVS v4.0 | NIST SP 800-63B | ISO/IEC 27001:2022 Annex A | Status |
| --- | --- | --- | --- | --- |
| Password policy & hashing | V2.1, V2.4 | §5.1.1 (AAL1/2) | A.5.17, A.8.24 | Implemented (note modern NIST guidance on composition/expiration) |
| Mandatory TOTP 2FA | V2.7, V2.8 | §5.1.5 (OTP) | A.5.17, A.8.5 | Implemented |
| Encrypted TOTP secrets | V2.7.1, V6.2 | §5.1.5.2 | A.8.24 | Implemented (requires persistent `APP_AES256_KEY`) |
| Brute-force lockout | V2.2.1 | §5.2.2 (Rate Limiting) | A.8.5 | Partial (session-level 2FA block bypassable by clearing cookie) |
| CSRF & security headers | V4.2.2, V14.4 | — | A.8.26, A.8.28 | Implemented |
| Parameterized SQL & auto-escaping | V5.3.4, V5.3.3 | — | A.8.28 | Implemented |
| Audit logging | V7.1, V7.2 | — | A.8.15 | Implemented (basic local SQLite table) |

---

## Threat Model & Verification Results

Manual functional and abuse-case scenarios verified against the running application (see [tests/VERIFICATION_CHECKLIST.md](tests/VERIFICATION_CHECKLIST.md)):

- Successful and failed account registration flows
- Weak password rejection (server-side policy + client-side strength indicator)
- CAPTCHA pass/fail validation across registration, login, and reset
- Duplicate username/email rejection
- Mandatory 2FA enrollment enforced prior to inserting user record
- Login success/failure paths and 5-attempt lockout trigger
- Password reset gated by email match, non-reuse history check, and TOTP verification

**Automated `pytest` suite status:** Not yet included in this release (see checklist for recommended automated coverage).

### Security Hardening Defaults Applied

- `app.py`: reads session secret from `FLASK_SECRET_KEY` env var (ephemeral `secrets.token_hex(32)` fallback for local dev).
- `app.py`: reads debug mode from `FLASK_DEBUG` env var (defaults to `false`).
- `database.py`: reads SQLite path from `DB_PATH` env var (defaults to `secure_app.db`).
- Local TLS certificates (`Cert/*.pem`) and runtime SQLite databases are excluded via `.gitignore`.

Key production gaps documented honestly in [CONTROLS_MAPPING.md](CONTROLS_MAPPING.md): ephemeral fallback AES key risk, plaintext secret compatibility branch, SQLite concurrency limits, `random.choices` vs `secrets.choice` for CAPTCHA generation, and legacy password expiration vs. modern NIST SP 800-63B guidance.

---

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Generate persistent keys:
python3 -c "import secrets; print('FLASK_SECRET_KEY=' + secrets.token_hex(32))"
python3 -c "import base64, os; print('APP_AES256_KEY=' + base64.urlsafe_b64encode(os.urandom(32)).decode())"

# Initialize clean database schema (warning: database.py drops existing tables when run directly)
python3 database.py

# Export environment variables (or load via python-dotenv / shell) and run
export FLASK_SECRET_KEY="<generated-secret>"
export APP_AES256_KEY="<generated-aes-key>"
export FLASK_DEBUG=false
python3 app.py
```

By default the app binds to HTTP port `5000` (override with `HTTP_PORT`). If TLS cert/key pairs exist in `Cert/` (gitignored), it switches to HTTPS on `HTTPS_PORT` (default `443`).

---

## Repository Layout

```text
app.py                      # Main Flask application and security middleware
database.py                 # SQLite connection helper and schema initializer
schema/init_db.sql          # Standalone clean DDL (zero populated data)
templates/                  # 8 Jinja2 auto-escaped HTML views
static/                     # CSS & client-side password strength JS
tests/VERIFICATION_CHECKLIST.md
CONTROLS_MAPPING.md         # Full ASVS / NIST 800-63B / ISO 27001:2022 matrix
.env.example
requirements.txt
LICENSE
```

---

## Portfolio Cross-Links

- Profile: [TheBinaryGhost](https://github.com/TheBinaryGhost)
- Detection Engineering Benchmark: [network-anomaly-detection-cicids](https://github.com/TheBinaryGhost/network-anomaly-detection-cicids)
- Cloud Security Architecture: [azure-secure-landing-zone-blueprint](https://github.com/TheBinaryGhost/azure-secure-landing-zone-blueprint)
- GRC / DFIR Case Studies: [cybersecurity-grc-case-studies](https://github.com/TheBinaryGhost/cybersecurity-grc-case-studies)

## License

Released under the [MIT License](LICENSE).
