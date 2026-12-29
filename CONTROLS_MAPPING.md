# Security Controls Mapping Matrix

Detailed alignment of controls implemented in `app.py` and `database.py` against **OWASP ASVS v4.0**, **NIST SP 800-63B**, and **ISO/IEC 27001:2022 Annex A**, including explicit gap findings and prioritized hardening recommendations.

---

## 1. Control Traceability Matrix

| # | Control Implemented | Code Location | OWASP ASVS v4.0 | NIST SP 800-63B | ISO/IEC 27001:2022 Annex A | Implementation Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Salted password hashing (Werkzeug `generate_password_hash` / `check_password_hash`) | `app.py` (`register`, `login`, `forgot_password`, `update_profile`, `force_password_change`) | V2.4.1, V2.4.2 | §5.1.1.2 (salted approved hash) | A.8.24 (Use of cryptography) | Implemented (upgrade note: prefer Argon2id for production) |
| 2 | Minimum 12-char password policy + complexity classes | `app.py` (`valid_password_policy`) | V2.1.1, V2.1.7 (partial) | §5.1.1.2 (length ≥8, advises *against* arbitrary composition rules) | A.5.17 (Authentication information) | Implemented — note NIST divergence |
| 3 | Password reuse prevention (`password_history` table) | `app.py` (`is_password_reused`), `database.py` | V2.1.7 (partial) | §5.1.1.2 (block breached/common passwords) | A.5.17 | Implemented (add breach-list check e.g. HIBP k-anonymity) |
| 4 | Periodic password expiration (30 days) | `app.py` (`PASSWORD_MAX_AGE_DAYS = 30`, `force_password_change`) | V2.1.10 (aligns with modern guidance: no arbitrary rotation) | §5.1.1.2 (recommends *no* periodic expiration without compromise evidence) | A.5.17 | Implemented — **policy drift flagged** |
| 5 | Mandatory TOTP 2FA on registration, login, and reset | `app.py` (`/register/2fa`, `/2fa/verify`, `/2fa/setup`, `/forgot_password`) | V2.7.1, V2.8.1, V2.8.3 | §5.1.5 (Look-up / Out-of-Band / OTP verifier) | A.5.17, A.8.5 (Secure authentication) | Implemented |
| 6 | AES-256-GCM encryption of stored TOTP seeds | `app.py` (`encrypt_secret`, `decrypt_secret`, `APP_AES256_KEY`) | V2.7.1, V6.2.1, V6.2.5 | §5.1.5.2 (encrypt authenticator secrets) | A.8.24 | Implemented (ephemeral fallback risk if env unset) |
| 7 | Account lockout (5 failed passwords → 60s DB lock) | `app.py` (`FAILED_LOGIN_THRESHOLD`, `LOCK_DURATION_SECONDS`) | V2.2.1 | §5.2.2 (Rate limiting, max 100 consecutive failed attempts) | A.8.5 | Implemented (add progressive backoff & IP throttling) |
| 8 | 2FA attempt throttle (5 invalid codes → 30s session block) | `app.py` (`pending_twofa_attempts`, `login_page_block_until`) | V2.2.1, V2.8.4 | §5.2.2 | A.8.5 | **Partial** — session-scoped only; persist in DB/Redis |
| 9 | Dynamic session-bound image CAPTCHA | `app.py` (`/captcha_image`, `generate_captcha_text`) | V2.2.1 (anti-automation) | §5.2.2 | A.8.5 | Implemented (uses `random.choices`, not `secrets.choice`) |
| 10 | Synchronizer-token CSRF validation on `POST` | `app.py` (`ensure_csrf_token`, `enforce_security_controls`) | V4.2.2 | — | A.8.26, A.8.28 | Implemented (use `hmac.compare_digest` for constant-time compare) |
| 11 | Parameterized SQLite queries (`?` placeholders) | `app.py`, `database.py` | V5.3.4 | — | A.8.28 (Secure coding) | Implemented |
| 12 | Jinja2 auto-escaping for HTML rendering | `templates/*.html` | V5.3.3 | — | A.8.28 | Implemented |
| 13 | HTTP security headers (`CSP`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS`) | `app.py` (`add_security_headers`) | V14.4.1–V14.4.7 | — | A.8.26 (Application security requirements) | Implemented (`unsafe-inline` present in `style-src`) |
| 14 | Hardened session cookie flags (`HttpOnly`, `SameSite=Lax`, conditional `Secure`) | `app.py` (`app.config`) | V3.4.1, V3.4.2, V3.4.3 | §7.1 (Session management) | A.8.5, A.8.26 | Implemented (rotate session ID via `session.clear()` on login privilege change) |
| 15 | Authentication audit event logging | `app.py` (`log_auth_event`), `auth_events` table | V7.1.1, V7.1.2, V7.2.2 | — | A.8.15 (Logging) | Implemented (missing IP/user-agent, centralized forwarding, integrity protection) |
| 16 | Constant-time CSRF/CAPTCHA comparison | `app.py` | V2.6 / V4.2 | — | A.8.28 | Gap (`!=` used instead of `hmac.compare_digest`) |
| 17 | Email validation & duplicate checks | `app.py` (`email_validator`, SQL checks) | V5.1.3 | — | A.8.26 | Implemented |

---

## 2. Prioritized Hardening Recommendations

| Priority | Finding | Recommended Remediation |
| --- | --- | --- |
| **P0** | Ephemeral AES-256-GCM fallback key when `APP_AES256_KEY` is missing | Fail closed at startup in production (`FLASK_ENV=production`) if `APP_AES256_KEY` or `FLASK_SECRET_KEY` is absent; manage keys via KMS / Vault / Azure Key Vault |
| **P0** | Plaintext TOTP fallback in `decrypt_secret()` (`if not stored_value.startswith('enc:')`) | Remove legacy plaintext branch after migrating all stored rows |
| **P0** | Session-only 2FA lockout (`pending_twofa_attempts`, `login_page_block_until`) | Store 2FA failed attempts and lockout timestamp in DB/Redis keyed to `user_id` + rate-limit by client IP |
| **P1** | Non-CSPRNG CAPTCHA generation (`random.choices`) | Switch `generate_captcha_text()` to `secrets.choice()` and consider rotating CAPTCHA after single validation failure |
| **P1** | Timing-safe comparisons | Use `hmac.compare_digest()` for CSRF token and CAPTCHA checks |
| **P1** | Session fixation defense | Call `session.clear()` before setting `session['user_id']` in `finalize_login()` (regenerating session cookie) |
| **P1** | SQLite concurrency & destructive `init_db()` | Move to PostgreSQL for multi-worker deployments; adopt Alembic migrations rather than `DROP TABLE IF EXISTS` |
| **P2** | NIST SP 800-63B password modernization | Replace mandatory 30-day rotation and rigid composition rules with ≥12–15 char passphrases + breached-password screening (NIST SP 800-63B-4) |
| **P2** | TOTP replay protection & recovery codes | Track last accepted TOTP time-step per user to prevent code replay within `valid_window=1`, and add hashed single-use recovery codes |
| **P2** | Centralized logging & alerting | Emit structured JSON logs (without secrets/PII) to stdout/SIEM; add failed-login spike alerts and correlation IDs |
| **P2** | CSP tightening & Argon2id | Remove `'unsafe-inline'` from `style-src` via nonces/hashed stylesheets; adopt `argon2-cffi` for password hashing |
| **P2** | Username/email enumeration hints | Unify error messages on `/register`, `/login`, and `/forgot_password` so attackers cannot enumerate valid usernames |
