# Verification Test Checklist

**Automated `pytest` suite:** *Not reported in source artifact.*  
The source evaluation relied on manual functional and security-oriented test scenarios documented below.

| ID | Scenario | Expected Behavior | Source Evaluation Status |
| --- | --- | --- | --- |
| T-01 | Successful registration with valid password, CAPTCHA, and 2FA code | User row inserted only after TOTP verification; hash stored in `password_history`; `REGISTER_SUCCESS` logged | Manually tested in source report |
| T-02 | Weak password rejection | Server rejects passwords <12 chars or missing upper/lower/digit/special; client shows feedback | Manually tested in source report |
| T-03 | CAPTCHA validation (register, login, forgot password) | Missing or wrong CAPTCHA blocks submission and regenerates challenge | Manually tested in source report |
| T-04 | Duplicate username or email rejection | Server rejects registration when username or email already exists | Manually tested in source report |
| T-05 | Mandatory 2FA enrollment during registration | Incomplete `/register/2fa` creates no account in `users` table | Manually tested in source report |
| T-06 | Login success/failure paths | Valid password + valid TOTP creates session; invalid credentials log `LOGIN_FAIL` | Manually tested in source report |
| T-07 | Lockout after 5 failed password attempts | DB sets `lock_until` (+60s); logs `LOGIN_LOCKOUT`; blocks subsequent attempts | Manually tested in source report |
| T-08 | Password reset with 2FA confirmation | Requires email match, policy compliance, non-reuse check, and valid TOTP; logs `RESET_SUCCESS` | Manually tested in source report |

## Recommended Automated Test Additions (Future Work)

- `pytest` fixtures using an isolated temp `DB_PATH`
- CSRF rejection test (missing token / mismatched `X-CSRF-Token`)
- Security headers assertion (`CSP`, `X-Frame-Options`, `nosniff`, `HSTS` over TLS)
- Password history reuse rejection test
- TOTP secret encryption verification (ensure DB stores `enc:` prefix, never plaintext Base32)
- Lockout boundary and cookie-clear bypass regression test
