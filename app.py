import os
import io
import base64
import sqlite3
import secrets
import time
import glob
from datetime import datetime, timedelta, timezone
from flask import Flask, render_template, request, redirect, url_for, flash, session, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from email_validator import validate_email, EmailNotValidError
from captcha.image import ImageCaptcha
import pyotp
import qrcode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import random
import string
from database import DB_PATH

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') == 'production'

PASSWORD_MAX_AGE_DAYS = 30
FAILED_LOGIN_THRESHOLD = 5
LOCK_DURATION_SECONDS = 60


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA busy_timeout = 5000')
    return conn


def parse_db_timestamp(ts):
    if not ts:
        return None
    try:
        return datetime.strptime(ts, '%Y-%m-%d %H:%M:%S')
    except ValueError:
        try:
            return datetime.strptime(ts, '%Y-%m-%d %H:%M:%S.%f')
        except ValueError:
            return None


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def seconds_until(ts):
    target = parse_db_timestamp(ts)
    if not target:
        return 0
    remaining = int((target - now_utc()).total_seconds())
    return max(0, remaining)


def password_expired(password_changed_at):
    changed_at = parse_db_timestamp(password_changed_at)
    if not changed_at:
        return True
    return now_utc() - changed_at >= timedelta(days=PASSWORD_MAX_AGE_DAYS)


def get_aes256_key():
    configured = os.environ.get('APP_AES256_KEY', '').strip()
    if configured:
        try:
            key = base64.urlsafe_b64decode(configured)
            if len(key) == 32:
                return key
        except Exception:
            pass

    if 'runtime_aes256_key' not in app.config:
        # Ephemeral fallback key for local development if env key is not configured.
        app.config['runtime_aes256_key'] = os.urandom(32)
    return app.config['runtime_aes256_key']


def encrypt_secret(plaintext):
    if not plaintext:
        return None
    key = get_aes256_key()
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
    token = base64.urlsafe_b64encode(nonce + ciphertext).decode('ascii')
    return f'enc:{token}'


def decrypt_secret(stored_value):
    if not stored_value:
        return None
    # Backward compatibility for plaintext secrets created before encryption.
    if not stored_value.startswith('enc:'):
        return stored_value

    key = get_aes256_key()
    aesgcm = AESGCM(key)
    raw = base64.urlsafe_b64decode(stored_value[4:].encode('ascii'))
    nonce, ciphertext = raw[:12], raw[12:]
    try:
        return aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
    except Exception:
        return None


def ensure_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)


def valid_password_policy(password):
    if len(password) < 12:
        return False, 'Password must be at least 12 characters long.'

    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_special = any(ch in string.punctuation for ch in password)

    if not (has_upper and has_lower and has_digit and has_special):
        return False, 'Password must include uppercase letters, lowercase letters, numbers, and special characters.'
    return True, None


def is_password_reused(cursor, user_id, candidate_password):
    cursor.execute('SELECT password_hash FROM password_history WHERE user_id = ?', (user_id,))
    for row in cursor.fetchall():
        if check_password_hash(row[0], candidate_password):
            return True
    return False


def log_auth_event(user_id, event_type, detail=''):
    # Audit logging should never break primary auth/profile flows.
    retries = 3
    for attempt in range(retries):
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute('INSERT INTO auth_events (user_id, event_type, detail) VALUES (?, ?, ?)', (user_id, event_type, detail))
            conn.commit()
            conn.close()
            return
        except sqlite3.OperationalError as exc:
            if 'database is locked' in str(exc).lower() and attempt < retries - 1:
                time.sleep(0.15)
                continue
            app.logger.warning('Audit event logging skipped: %s', exc)
            return

def generate_captcha_text(length=6):
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=length))


def finalize_login(user_id, password_changed_at):
    session['user_id'] = user_id
    session['must_change_password'] = password_expired(password_changed_at)

    conn = get_db_connection()
    c = conn.cursor()
    c.execute(
        'UPDATE users SET last_login = CURRENT_TIMESTAMP, failed_login_attempts = 0, lock_until = NULL WHERE id = ?',
        (user_id,)
    )
    conn.commit()
    conn.close()

    session.pop('pending_twofa_user_id', None)
    session.pop('pending_twofa_attempts', None)
    session.pop('pending_password_changed_at', None)
    session.pop('login_captcha', None)


def build_qr_data_uri(otpauth_uri):
    qr = qrcode.QRCode(box_size=8, border=2)
    qr.add_data(otpauth_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color='black', back_color='white')
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    encoded = base64.b64encode(buffer.getvalue()).decode('ascii')
    return f"data:image/png;base64,{encoded}"


def discover_local_ssl_context():
    cert_dir = os.path.join(os.path.dirname(__file__), 'Cert')
    if not os.path.isdir(cert_dir):
        return None

    cert_candidates = sorted(glob.glob(os.path.join(cert_dir, '*.pem')))
    for cert_path in cert_candidates:
        if cert_path.endswith('-key.pem'):
            continue

        key_path = cert_path.replace('.pem', '-key.pem')
        if os.path.exists(key_path):
            return cert_path, key_path

    return None


@app.context_processor
def inject_csrf_token():
    ensure_csrf_token()
    return {'csrf_token': session.get('csrf_token', '')}


@app.before_request
def enforce_security_controls():
    ensure_csrf_token()

    if request.method == 'POST' and request.endpoint not in {'static'}:
        token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
        if not token or token != session.get('csrf_token'):
            flash('Request blocked due to CSRF token mismatch. Please try again.', 'error')
            # Keep the user in context when account-settings actions fail CSRF.
            if request.endpoint in {'update_profile'} and session.get('user_id'):
                return redirect(url_for('index', view='settings'))

            fallback = url_for('index') if session.get('user_id') else url_for('login')
            return redirect(request.referrer or fallback)

    if session.get('user_id') and session.get('must_change_password'):
        allowed_endpoints = {
            'force_password_change',
            'logout',
            'captcha_image',
            'static'
        }
        if request.endpoint not in allowed_endpoints:
            return redirect(url_for('force_password_change'))


@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

# --- LANDING PAGE ---
@app.route('/')
def index():
    user = None
    if 'user_id' in session:
        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            'SELECT username, email, created_at, last_login, twofa_enabled, password_changed_at FROM users WHERE id = ?',
            (session['user_id'],)
        )
        row = c.fetchone()
        conn.close()
        if row:
            user = {
                'username': row[0],
                'email': row[1],
                'created_at': row[2],
                'last_login': row[3],
                'twofa_enabled': bool(row[4]),
                'password_changed_at': row[5]
            }
    return render_template('index.html', user=user)

# --- LOGOUT ---
@app.route('/logout')
def logout():
    session.clear()
    flash("You have been securely signed out.", "success")
    return redirect(url_for('index'))

# --- LOGIN ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    blocked_until = session.get('login_page_block_until')
    if blocked_until and seconds_until(blocked_until) > 0:
        remaining = seconds_until(blocked_until)
        if request.method == 'POST':
            flash(f'Login is temporarily blocked for {remaining} seconds.', 'error')
            return redirect(url_for('login'))
        return render_template('login.html', login_blocked_seconds=remaining)

    # Clear stale block marker.
    if blocked_until:
        session.pop('login_page_block_until', None)

    if request.method == 'POST':
        # Validate CAPTCHA first
        captcha_input = request.form.get('captcha', '').upper()
        if 'login_captcha' not in session or captcha_input != session['login_captcha']:
            flash("Invalid CAPTCHA. Please try again.", "error")
            session['login_captcha'] = generate_captcha_text()
            return redirect(url_for('login'))

        username = request.form.get('username', '').strip()
        password = request.form.get('password')

        conn = get_db_connection()
        c = conn.cursor()
        c.execute(
            'SELECT id, password_hash, twofa_enabled, password_changed_at, failed_login_attempts, lock_until '
            'FROM users WHERE username = ?',
            (username,)
        )
        user_record = c.fetchone()

        if user_record and user_record[5]:
            lock_until = parse_db_timestamp(user_record[5])
            if lock_until and now_utc() < lock_until:
                remaining = int((lock_until - now_utc()).total_seconds())
                session['login_page_block_until'] = lock_until.strftime('%Y-%m-%d %H:%M:%S')
                conn.close()
                flash(f'Account locked due to failed attempts. Try again in {remaining} seconds.', 'error')
                return redirect(url_for('login'))

        if user_record and check_password_hash(user_record[1], password):
            c.execute('UPDATE users SET failed_login_attempts = 0, lock_until = NULL WHERE id = ?', (user_record[0],))
            conn.commit()
            conn.close()
            log_auth_event(user_record[0], 'LOGIN_PASSWORD_OK', 'Password validated.')

            if user_record[2]:
                session['pending_twofa_user_id'] = user_record[0]
                session['pending_twofa_attempts'] = 0
                session['pending_password_changed_at'] = user_record[3]
                session.pop('login_captcha', None)
                flash("Password verified. Enter your authenticator code to finish sign in.", "success")
                return redirect(url_for('twofa_verify'))

            finalize_login(user_record[0], user_record[3])
            log_auth_event(user_record[0], 'LOGIN_SUCCESS', 'User authenticated without 2FA.')
            if session.get('must_change_password'):
                flash('Password expired. You must set a new password before continuing.', 'error')
                return redirect(url_for('force_password_change'))
            flash("Welcome back! You have successfully authenticated.", "success")
            return redirect(url_for('index'))
        else:
            if user_record:
                failed_attempts = int(user_record[4] or 0) + 1
                if failed_attempts >= FAILED_LOGIN_THRESHOLD:
                    lock_until = now_utc() + timedelta(seconds=LOCK_DURATION_SECONDS)
                    c.execute(
                        'UPDATE users SET failed_login_attempts = 0, lock_until = ? WHERE id = ?',
                        (lock_until.strftime('%Y-%m-%d %H:%M:%S'), user_record[0])
                    )
                    conn.commit()
                    session['login_page_block_until'] = lock_until.strftime('%Y-%m-%d %H:%M:%S')
                    conn.close()
                    log_auth_event(user_record[0], 'LOGIN_LOCKOUT', 'Account locked for 60 seconds.')
                    flash('Too many failed attempts. Account locked for 1 minute.', 'error')
                    session['login_captcha'] = generate_captcha_text()
                    return redirect(url_for('login'))

                c.execute('UPDATE users SET failed_login_attempts = ? WHERE id = ?', (failed_attempts, user_record[0]))
                conn.commit()
                log_auth_event(user_record[0], 'LOGIN_FAIL', f'Failed login attempt #{failed_attempts}.')
            conn.close()
            flash("Invalid username or password. Please try again.", "error")
            session['login_captcha'] = generate_captcha_text()
            return redirect(url_for('login'))

    session['login_captcha'] = generate_captcha_text()
    return render_template('login.html', login_blocked_seconds=0)


@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        step = request.form.get('step', 'validate')

        if step == 'validate':
            captcha_input = request.form.get('captcha', '').upper()
            if 'forgot_captcha' not in session or captcha_input != session['forgot_captcha']:
                flash('Invalid CAPTCHA. Please try again.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip()
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')

            if new_password != confirm_password:
                flash('Passwords do not match.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            valid_password, password_message = valid_password_policy(new_password)
            if not valid_password:
                flash(password_message, 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            conn = get_db_connection()
            c = conn.cursor()
            c.execute(
                'SELECT id, email, twofa_enabled, twofa_secret FROM users WHERE username = ?',
                (username,)
            )
            user_record = c.fetchone()

            if not user_record:
                conn.close()
                flash('Password reset request could not be validated.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            if user_record[1].lower() != email.lower():
                conn.close()
                log_auth_event(user_record[0], 'RESET_FAIL', 'Email mismatch during password reset.')
                flash('Password reset request could not be validated.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            twofa_secret = decrypt_secret(user_record[3])
            if not user_record[2] or not twofa_secret:
                conn.close()
                log_auth_event(user_record[0], 'RESET_FAIL', '2FA not enabled during password reset.')
                flash('2FA must be enabled on this account to reset password.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            if is_password_reused(c, user_record[0], new_password):
                conn.close()
                flash('You cannot reuse any previous password.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            conn.close()

            session['pending_reset_user_id'] = user_record[0]
            session['pending_reset_password_hash'] = generate_password_hash(new_password)
            session['pending_reset_username'] = username
            session.pop('forgot_captcha', None)
            flash('Identity and new password validated. Enter 2FA code to finalize reset.', 'success')
            return render_template('forgot_password.html', step='twofa', username=username)

        if step == 'twofa':
            pending_user_id = session.get('pending_reset_user_id')
            pending_hash = session.get('pending_reset_password_hash')
            pending_username = session.get('pending_reset_username')
            twofa_code = request.form.get('twofa_code', '').strip().replace(' ', '')

            if not pending_user_id or not pending_hash:
                flash('Reset session expired. Please validate details again.', 'error')
                session['forgot_captcha'] = generate_captcha_text()
                return redirect(url_for('forgot_password'))

            conn = get_db_connection()
            c = conn.cursor()
            c.execute('SELECT twofa_enabled, twofa_secret FROM users WHERE id = ?', (pending_user_id,))
            user_record = c.fetchone()

            twofa_secret = decrypt_secret(user_record[1]) if user_record else None
            if not user_record or not user_record[0] or not twofa_secret or not pyotp.TOTP(twofa_secret).verify(twofa_code, valid_window=1):
                conn.close()
                log_auth_event(pending_user_id, 'RESET_FAIL', '2FA validation failed during reset confirmation.')
                flash('Invalid 2FA code. Please try again.', 'error')
                return render_template('forgot_password.html', step='twofa', username=pending_username)

            c.execute(
                'UPDATE users SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP, failed_login_attempts = 0, lock_until = NULL '
                'WHERE id = ?',
                (pending_hash, pending_user_id)
            )
            c.execute('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', (pending_user_id, pending_hash))
            conn.commit()
            conn.close()

            session.pop('pending_reset_user_id', None)
            session.pop('pending_reset_password_hash', None)
            session.pop('pending_reset_username', None)
            log_auth_event(pending_user_id, 'RESET_SUCCESS', 'Password reset completed after 2FA confirmation.')
            flash('Password reset successful. Please sign in with your new password.', 'success')
            return redirect(url_for('login'))

    session['forgot_captcha'] = generate_captcha_text()
    return render_template('forgot_password.html', step='validate')


@app.route('/2fa/verify', methods=['GET', 'POST'])
def twofa_verify():
    pending_user_id = session.get('pending_twofa_user_id')
    if not pending_user_id:
        flash("Your 2FA session has expired. Please sign in again.", "error")
        return redirect(url_for('login'))

    attempts = session.get('pending_twofa_attempts', 0)
    if attempts >= 5:
        session.pop('pending_twofa_user_id', None)
        session.pop('pending_twofa_attempts', None)
        session.pop('pending_password_changed_at', None)
        flash("Too many invalid 2FA attempts. Please sign in again.", "error")
        return redirect(url_for('login'))

    if request.method == 'POST':
        twofa_code = request.form.get('twofa_code', '').strip().replace(' ', '')

        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT twofa_enabled, twofa_secret FROM users WHERE id = ?", (pending_user_id,))
        user_record = c.fetchone()
        conn.close()

        if not user_record or not user_record[0] or not user_record[1]:
            flash("2FA is not available for this account. Please sign in again.", "error")
            return redirect(url_for('login'))

        decrypted_secret = decrypt_secret(user_record[1])
        if decrypted_secret and pyotp.TOTP(decrypted_secret).verify(twofa_code, valid_window=1):
            finalize_login(
                pending_user_id,
                session.get('pending_password_changed_at')
            )
            log_auth_event(pending_user_id, 'LOGIN_SUCCESS', 'User authenticated with 2FA.')
            if session.get('must_change_password'):
                flash('Password expired. You must set a new password before continuing.', 'error')
                return redirect(url_for('force_password_change'))
            flash("Welcome back! 2FA verification succeeded.", "success")
            return redirect(url_for('index'))

        session['pending_twofa_attempts'] = attempts + 1
        if session['pending_twofa_attempts'] >= 5:
            block_until = (now_utc() + timedelta(seconds=30)).strftime('%Y-%m-%d %H:%M:%S')
            session['login_page_block_until'] = block_until
            session.pop('pending_twofa_user_id', None)
            session.pop('pending_twofa_attempts', None)
            session.pop('pending_password_changed_at', None)
            flash("Too many invalid 2FA attempts. Login is blocked for 30 seconds.", "error")
            return redirect(url_for('login'))

        flash("Invalid authenticator code. Please try again.", "error")

    remaining_attempts = 5 - session.get('pending_twofa_attempts', 0)
    return render_template('twofa_verify.html', remaining_attempts=remaining_attempts)


@app.route('/2fa/setup', methods=['GET', 'POST'])
def twofa_setup():
    if 'user_id' not in session:
        flash("Please sign in to configure 2FA.", "error")
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT username, email, twofa_enabled FROM users WHERE id = ?", (user_id,))
    user_record = c.fetchone()

    if not user_record:
        conn.close()
        flash("Account not found.", "error")
        return redirect(url_for('index'))

    if user_record[2]:
        conn.close()
        flash("2FA is already enabled for your account.", "success")
        return redirect(url_for('index'))

    secret = session.get('twofa_setup_secret')
    if not secret:
        secret = pyotp.random_base32()
        session['twofa_setup_secret'] = secret

    if request.method == 'POST':
        twofa_code = request.form.get('twofa_code', '').strip().replace(' ', '')
        if pyotp.TOTP(secret).verify(twofa_code, valid_window=1):
            encrypted_secret = encrypt_secret(secret)
            c.execute("UPDATE users SET twofa_enabled = 1, twofa_secret = ? WHERE id = ?", (encrypted_secret, user_id))
            conn.commit()
            conn.close()
            session.pop('twofa_setup_secret', None)
            log_auth_event(user_id, 'TWOFA_ENABLED', 'User enabled 2FA.')
            flash("2FA has been enabled successfully.", "success")
            return redirect(url_for('index'))

        flash("Invalid code. Ensure your authenticator app is synced and try again.", "error")

    otpauth_uri = pyotp.TOTP(secret).provisioning_uri(name=user_record[1], issuer_name="TechTroops")
    qr_data_uri = build_qr_data_uri(otpauth_uri)
    conn.close()
    return render_template('twofa_setup.html', secret=secret, qr_data_uri=qr_data_uri)

# --- REGISTRATION ---
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # 1. CAPTCHA Validation
        captcha_input = request.form.get('captcha', '').upper()
        if 'captcha_text' not in session or captcha_input != session['captcha_text']:
            flash("Invalid CAPTCHA. Please try again — this confirms you are human.", "error")
            return redirect(url_for('register'))

        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # 2. Email Validation
        try:
            emailinfo = validate_email(email, check_deliverability=False)
            email = emailinfo.normalized
        except EmailNotValidError as e:
            flash(str(e), "error")
            return redirect(url_for('register'))

        # 3. Password Match Check
        if password != confirm_password:
            flash("Passwords do not match. Please re-enter.", "error")
            return redirect(url_for('register'))

        # 4. Server-side Password Strength Policy
        valid_password, password_message = valid_password_policy(password)
        if not valid_password:
            flash(password_message, "error")
            return redirect(url_for('register'))

        # 5. Check for duplicate username or email
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, email))
        if c.fetchone():
            flash("That username or email is already registered. Please sign in or use a different one.", "error")
            conn.close()
            return redirect(url_for('register'))
        conn.close()

        # 6. Stage registration and require successful 2FA setup before account creation
        hashed_password = generate_password_hash(password)
        session['pending_registration_username'] = username
        session['pending_registration_email'] = email
        session['pending_registration_password_hash'] = hashed_password
        session.pop('captcha_text', None)

        flash('Account details validated. Complete 2FA setup to finish registration.', 'info')
        return redirect(url_for('register_twofa'))

    # GET: generate CAPTCHA
    session['captcha_text'] = generate_captcha_text()
    return render_template('register.html')


@app.route('/register/2fa', methods=['GET', 'POST'])
def register_twofa():
    pending_username = session.get('pending_registration_username')
    pending_email = session.get('pending_registration_email')
    pending_password_hash = session.get('pending_registration_password_hash')

    if not pending_username or not pending_email or not pending_password_hash:
        flash('Registration session expired. Please complete registration again.', 'error')
        return redirect(url_for('register'))

    secret = session.get('pending_registration_twofa_secret')
    if not secret:
        secret = pyotp.random_base32()
        session['pending_registration_twofa_secret'] = secret

    if request.method == 'POST':
        twofa_code = request.form.get('twofa_code', '').strip().replace(' ', '')
        if not pyotp.TOTP(secret).verify(twofa_code, valid_window=1):
            flash('Invalid 2FA code. Please try again.', 'error')
            otpauth_uri = pyotp.TOTP(secret).provisioning_uri(name=pending_email, issuer_name='TechTroops')
            qr_data_uri = build_qr_data_uri(otpauth_uri)
            return render_template(
                'twofa_setup.html',
                secret=secret,
                qr_data_uri=qr_data_uri,
                form_action=url_for('register_twofa'),
                title='Complete Registration with 2FA',
                subtitle='Set up your authenticator app and verify one code to finish creating your account.',
                submit_label='Verify 2FA and Create Account',
                cancel_url=url_for('register'),
                step_badge='Step 2 of 2',
                step_label='2FA Verification'
            )

        conn = get_db_connection()
        c = conn.cursor()
        c.execute('SELECT id FROM users WHERE username = ? OR email = ?', (pending_username, pending_email))
        if c.fetchone():
            conn.close()
            session.pop('pending_registration_username', None)
            session.pop('pending_registration_email', None)
            session.pop('pending_registration_password_hash', None)
            session.pop('pending_registration_twofa_secret', None)
            flash('That username or email is already registered. Please try registering again.', 'error')
            return redirect(url_for('register'))

        encrypted_secret = encrypt_secret(secret)
        c.execute(
            'INSERT INTO users (username, email, password_hash, twofa_enabled, twofa_secret) VALUES (?, ?, ?, 1, ?)',
            (pending_username, pending_email, pending_password_hash, encrypted_secret)
        )
        user_id = c.lastrowid
        c.execute('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', (user_id, pending_password_hash))
        conn.commit()
        conn.close()

        session.pop('pending_registration_username', None)
        session.pop('pending_registration_email', None)
        session.pop('pending_registration_password_hash', None)
        session.pop('pending_registration_twofa_secret', None)

        log_auth_event(user_id, 'REGISTER_SUCCESS', 'New account created with mandatory 2FA setup.')
        flash('Registration complete! 2FA is enabled. Please sign in.', 'success')
        return redirect(url_for('login'))

    otpauth_uri = pyotp.TOTP(secret).provisioning_uri(name=pending_email, issuer_name='TechTroops')
    qr_data_uri = build_qr_data_uri(otpauth_uri)
    return render_template(
        'twofa_setup.html',
        secret=secret,
        qr_data_uri=qr_data_uri,
        form_action=url_for('register_twofa'),
        title='Complete Registration with 2FA',
        subtitle='Set up your authenticator app and verify one code to finish creating your account.',
        submit_label='Verify 2FA and Create Account',
        cancel_url=url_for('register'),
        step_badge='Step 2 of 2',
        step_label='2FA Verification'
    )

# --- UPDATE PROFILE ---
@app.route('/update_profile', methods=['POST'])
def update_profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    user_id = session['user_id']
    email = request.form.get('email', '').strip()
    new_password = request.form.get('new_password', '')
    current_password = request.form.get('current_password', '')
    password_was_changed = False

    # 1. Verify Current Password
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT password_hash, email FROM users WHERE id = ?", (user_id,))
    user_record = c.fetchone()
    
    if not user_record or not check_password_hash(user_record[0], current_password):
        flash("Invalid current password. Changes not authorised.", "error")
        conn.close()
        return redirect(url_for('index'))

    old_email = user_record[1]

    # 2. Update Email if changed
    if email and email != old_email:
        try:
            emailinfo = validate_email(email, check_deliverability=False)
            email = emailinfo.normalized
            
            # Check for duplicate
            c.execute("SELECT id FROM users WHERE email = ? AND id != ?", (email, user_id))
            if c.fetchone():
                flash("This email is already in use by another member.", "error")
                conn.close()
                return redirect(url_for('index'))
                
            c.execute("UPDATE users SET email = ? WHERE id = ?", (email, user_id))
        except EmailNotValidError as e:
            flash(f"Invalid email: {str(e)}", "error")
            conn.close()
            return redirect(url_for('index'))

    # 3. Update Password if provided
    if new_password:
        valid_password, password_message = valid_password_policy(new_password)
        if not valid_password:
            flash(password_message, "error")
            conn.close()
            return redirect(url_for('index'))

        if is_password_reused(c, user_id, new_password):
            flash("You cannot reuse any previous password.", "error")
            conn.close()
            return redirect(url_for('index'))

        hashed_new_password = generate_password_hash(new_password)
        c.execute(
            'UPDATE users SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP WHERE id = ?',
            (hashed_new_password, user_id)
        )
        # Log to history
        c.execute("INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)", (user_id, hashed_new_password))
        session['must_change_password'] = False
        password_was_changed = True

    conn.commit()
    conn.close()
    if password_was_changed:
        log_auth_event(user_id, 'PASSWORD_CHANGE', 'User changed password from profile settings.')
    flash("Profile updated successfully! Security integrity verified.", "success")
    return redirect(url_for('index'))


@app.route('/force_password_change', methods=['GET', 'POST'])
def force_password_change():
    if 'user_id' not in session:
        flash('Please sign in first.', 'error')
        return redirect(url_for('login'))

    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        if new_password != confirm_password:
            flash('Passwords do not match.', 'error')
            return redirect(url_for('force_password_change'))

        valid_password, password_message = valid_password_policy(new_password)
        if not valid_password:
            flash(password_message, 'error')
            return redirect(url_for('force_password_change'))

        conn = get_db_connection()
        c = conn.cursor()
        c.execute('SELECT password_hash FROM users WHERE id = ?', (session['user_id'],))
        user_record = c.fetchone()

        if not user_record or not check_password_hash(user_record[0], current_password):
            conn.close()
            flash('Invalid current password.', 'error')
            return redirect(url_for('force_password_change'))

        if is_password_reused(c, session['user_id'], new_password):
            conn.close()
            flash('You cannot reuse any previous password.', 'error')
            return redirect(url_for('force_password_change'))

        hashed_new_password = generate_password_hash(new_password)
        c.execute(
            'UPDATE users SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP WHERE id = ?',
            (hashed_new_password, session['user_id'])
        )
        c.execute('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', (session['user_id'], hashed_new_password))
        conn.commit()
        conn.close()

        session['must_change_password'] = False
        log_auth_event(session['user_id'], 'PASSWORD_ROTATION', 'Mandatory monthly password rotation completed.')
        flash('Password updated successfully.', 'success')
        return redirect(url_for('index'))

    return render_template('force_password_change.html')


# --- CAPTCHA IMAGE GENERATOR ---
@app.route('/captcha_image')
def captcha_image():
    captcha_type = request.args.get('type', 'register')
    if captcha_type == 'login':
        session_key = 'login_captcha'
    elif captcha_type == 'forgot':
        session_key = 'forgot_captcha'
    else:
        session_key = 'captcha_text'
    
    # Generate and store a NEW captcha text on every image request
    captcha_text = generate_captcha_text()
    session[session_key] = captcha_text
    
    image = ImageCaptcha(width=280, height=100)
    data = image.generate(captcha_text)
    response = make_response(data.getvalue())
    response.headers['Content-Type'] = 'image/png'
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return response


if __name__ == '__main__':
    from database import init_db, ensure_twofa_columns, ensure_security_columns
    if not os.path.exists(DB_PATH):
        init_db()
    ensure_twofa_columns()
    ensure_security_columns()

    ssl_context = discover_local_ssl_context()
    try:
        https_port = int(os.environ.get('HTTPS_PORT', '443'))
    except ValueError:
        https_port = 443

    try:
        http_port = int(os.environ.get('HTTP_PORT', '5000'))
    except ValueError:
        http_port = 5000

    if ssl_context:
        print(f"[HTTPS] Using certificate: {ssl_context[0]}")
        port = https_port
    else:
        print('[HTTP] No local certificate found in Cert/. Running without TLS.')
        port = http_port

    print(f"[START] Listening on port {port}")
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(debug=debug_mode, port=port, ssl_context=ssl_context)
