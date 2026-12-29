# Verification Test Checklist

**Automated `pytest` suite:** Not yet included in this release.  
The application controls were validated via the manual functional and security test matrix below.

| ID | Scenario | Expected Behavior | Status |
| --- | --- | --- | --- |
| T-01 | Successful registration with valid password, CAPTCHA, and 2FA code | User row inserted only after TOTP verification; hash stored in `password_history`; `REGISTER_SUCCESS` logged | Verified manually |
| T-02 | Weak password rejection | Server rejects passwords <12 chars or missing upper/lower/digit/special; client shows feedback | Verified manually |
| T-03 | CAPTCHA validation (register, login, forgot password) | Missing or wrong CAPTCHA blocks submission and regenerates challenge | Verified manually |
| T-04 | Duplicate username or email rejection | Server rejects registration when username or email already exists | Verified manually |
| T-05 | Mandatory 2FA enrollment during registration | Incomplete `/register/2fa` creates no account in `users` table | Verified manually |
| T-06 | Login success/failure paths | Valid password + valid TOTP creates session; invalid credentials log `LOGIN_FAIL` | Verified manually |
| T-07 | Lockout after 5 failed password attempts | DB sets `lock_until` (+60s); logs `LOGIN_LOCKOUT`; blocks subsequent attempts | Verified manually |
| T-08 | Password reset with 2FA confirmation | Requires email match, policy compliance, non-reuse check, and valid TOTP; logs `RESET_SUCCESS` | Verified manually |

## Recommended Automated Test Additions (Future Work)

- `pytest` fixtures using an isolated temp `DB_PATH`
- CSRF rejection test (missing token / mismatched `X-CSRF-Token`)
- Security headers assertion (`CSP`, `X-Frame-Options`, `nosniff`, `HSTS` over TLS)
- Password history reuse rejection test
- TOTP secret encryption verification (ensure DB stores `enc:` prefix, never plaintext Base32)
- Lockout boundary and cookie-clear bypass regression test
