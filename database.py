import os
import sqlite3

DB_PATH = os.environ.get('DB_PATH', 'secure_app.db')

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA busy_timeout = 5000')
    return conn

def init_db():
    conn = get_db_connection()
    c = conn.cursor()
    
    # In a real environment, we'd use Alembic migrations. 
    # For this prototype, we'll recreate the table if we run this script directly to apply new schemas.
    c.execute('DROP TABLE IF EXISTS auth_events')
    c.execute('DROP TABLE IF EXISTS password_history')
    c.execute('DROP TABLE IF EXISTS users')

    # Create Users table securely
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            twofa_enabled INTEGER NOT NULL DEFAULT 0,
            twofa_secret TEXT,
            failed_login_attempts INTEGER NOT NULL DEFAULT 0,
            lock_until TIMESTAMP NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            password_changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create Password History table to ensure no repeated passwords
    c.execute('''
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            password_hash TEXT NOT NULL,
            changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    
    c.execute('''
        CREATE TABLE IF NOT EXISTS auth_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            event_type TEXT NOT NULL,
            detail TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    
    conn.commit()
    conn.close()


def ensure_twofa_columns():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("PRAGMA table_info(users)")
    existing_columns = {row[1] for row in c.fetchall()}

    if 'twofa_enabled' not in existing_columns:
        c.execute("ALTER TABLE users ADD COLUMN twofa_enabled INTEGER NOT NULL DEFAULT 0")
    if 'twofa_secret' not in existing_columns:
        c.execute("ALTER TABLE users ADD COLUMN twofa_secret TEXT")

    # Best-effort migration from legacy factor columns when present.
    legacy_enabled_col = next(
        (col for col in existing_columns if col.endswith('fa_enabled') and col != 'twofa_enabled'),
        None
    )
    legacy_secret_col = next(
        (col for col in existing_columns if col.endswith('fa_secret') and col != 'twofa_secret'),
        None
    )

    if legacy_enabled_col:
        c.execute(
            f'UPDATE users SET twofa_enabled = COALESCE(twofa_enabled, {legacy_enabled_col}, 0) '
            f'WHERE {legacy_enabled_col} IS NOT NULL'
        )
    if legacy_secret_col:
        c.execute(
            f'UPDATE users SET twofa_secret = COALESCE(twofa_secret, {legacy_secret_col}) '
            f'WHERE {legacy_secret_col} IS NOT NULL'
        )

    conn.commit()
    conn.close()


def ensure_security_columns():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute('PRAGMA table_info(users)')
    existing_columns = {row[1] for row in c.fetchall()}

    if 'password_changed_at' not in existing_columns:
        c.execute('ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP')
    if 'failed_login_attempts' not in existing_columns:
        c.execute('ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0')
    if 'lock_until' not in existing_columns:
        c.execute('ALTER TABLE users ADD COLUMN lock_until TIMESTAMP NULL')

    c.execute('''
        CREATE TABLE IF NOT EXISTS auth_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            event_type TEXT NOT NULL,
            detail TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')

    conn.commit()
    conn.close()

if __name__ == '__main__':
    init_db()
    ensure_twofa_columns()
    ensure_security_columns()
    print("Database initialized successfully with updated schema.")
