"""Thin database layer.

Production uses MySQL (via PyMySQL). Automated tests use SQLite so they can run
without a database server. SQL in this project is written with '?' placeholders;
they are converted to '%s' for MySQL.
"""
import os
import sqlite3
from flask import current_app, g

SCHEMA_SQLITE = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS user (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(100) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    phone_number VARCHAR(20),
    registration_date DATE NOT NULL,
    account_status VARCHAR(10) NOT NULL DEFAULT 'active',
    last_login DATETIME,
    email_verified INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until DATETIME,
    token_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admin (
    admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'admin',
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until DATETIME,
    token_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS coral_record (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
    image_path VARCHAR(255) NOT NULL,
    prediction VARCHAR(20) NOT NULL,
    confidence FLOAT NOT NULL,
    upload_date DATETIME NOT NULL,
    site_name VARCHAR(100),
    notes VARCHAR(500),
    review_status VARCHAR(20) NOT NULL DEFAULT 'Pending',
    reviewed_label VARCHAR(20),
    review_note VARCHAR(255),
    review_reason VARCHAR(60),
    ai_explanation VARCHAR(400),
    reviewed_at DATETIME
);
CREATE TABLE IF NOT EXISTS coral_location (
    location_id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL UNIQUE REFERENCES coral_record(record_id) ON DELETE CASCADE,
    latitude DOUBLE,
    longitude DOUBLE,
    sea_surface_temperature FLOAT
);
CREATE TABLE IF NOT EXISTS announcement (
    announcement_id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER,
    title VARCHAR(120) NOT NULL,
    message VARCHAR(1000) NOT NULL,
    level VARCHAR(10) NOT NULL DEFAULT 'Info',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL
);
CREATE TABLE IF NOT EXISTS password_reset (
    reset_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
    code_hash VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);
CREATE TABLE IF NOT EXISTS email_verification (
    verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
    code_hash VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_role VARCHAR(10),
    actor_id INTEGER,
    action VARCHAR(50) NOT NULL,
    target VARCHAR(100),
    details VARCHAR(255),
    ip_address VARCHAR(45),
    created_at DATETIME NOT NULL
);
"""

EXTRA_SQLITE_TABLES = """CREATE TABLE IF NOT EXISTS email_verification (
    verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE,
    code_hash VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_role VARCHAR(10),
    actor_id INTEGER,
    action VARCHAR(50) NOT NULL,
    target VARCHAR(100),
    details VARCHAR(255),
    ip_address VARCHAR(45),
    created_at DATETIME NOT NULL
);
"""

# Columns and tables added after the first release. migrate() adds whatever is missing so an
# existing MySQL database keeps its data when the server is updated.
NEW_COLUMNS = [
    ("user", "account_status", "VARCHAR(10) NOT NULL DEFAULT 'active'"),
    ("user", "last_login", "DATETIME NULL"),
    ("coral_record", "site_name", "VARCHAR(100) NULL"),
    ("coral_record", "notes", "VARCHAR(500) NULL"),
    ("coral_record", "review_status", "VARCHAR(20) NOT NULL DEFAULT 'Pending'"),
    ("coral_record", "reviewed_label", "VARCHAR(20) NULL"),
    ("coral_record", "review_note", "VARCHAR(255) NULL"),
    ("coral_record", "reviewed_at", "DATETIME NULL"),
    ("coral_record", "review_reason", "VARCHAR(60) NULL"),
    ("coral_record", "ai_explanation", "VARCHAR(400) NULL"),
    # security improvements (existing accounts count as verified)
    ("user", "email_verified", "TINYINT(1) NOT NULL DEFAULT 1"),
    ("user", "failed_logins", "INT NOT NULL DEFAULT 0"),
    ("user", "locked_until", "DATETIME NULL"),
    ("user", "token_version", "INT NOT NULL DEFAULT 0"),
    ("admin", "failed_logins", "INT NOT NULL DEFAULT 0"),
    ("admin", "locked_until", "DATETIME NULL"),
    ("admin", "token_version", "INT NOT NULL DEFAULT 0"),
]
EMAIL_VERIFICATION_MYSQL = """CREATE TABLE IF NOT EXISTS email_verification (
    verification_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    code_hash VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    used TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    CONSTRAINT fk_verify_user FOREIGN KEY (user_id) REFERENCES `user`(user_id) ON DELETE CASCADE
) ENGINE=InnoDB"""
AUDIT_LOG_MYSQL = """CREATE TABLE IF NOT EXISTS audit_log (
    log_id INT AUTO_INCREMENT PRIMARY KEY,
    actor_role VARCHAR(10) NULL,
    actor_id INT NULL,
    action VARCHAR(50) NOT NULL,
    target VARCHAR(100) NULL,
    details VARCHAR(255) NULL,
    ip_address VARCHAR(45) NULL,
    created_at DATETIME NOT NULL
) ENGINE=InnoDB"""
PASSWORD_RESET_MYSQL = """CREATE TABLE IF NOT EXISTS password_reset (
    reset_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    code_hash VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    used TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    CONSTRAINT fk_reset_user FOREIGN KEY (user_id) REFERENCES `user`(user_id) ON DELETE CASCADE
) ENGINE=InnoDB"""
ANNOUNCEMENT_MYSQL = """CREATE TABLE IF NOT EXISTS announcement (
    announcement_id INT AUTO_INCREMENT PRIMARY KEY,
    admin_id INT NULL,
    title VARCHAR(120) NOT NULL,
    message VARCHAR(1000) NOT NULL,
    level VARCHAR(10) NOT NULL DEFAULT 'Info',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL
) ENGINE=InnoDB"""


class Database:
    def __init__(self, url):
        self.url = url
        if url.startswith("sqlite:///"):
            self.kind = "sqlite"
            self.conn = sqlite3.connect(url[len("sqlite:///"):], detect_types=0)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON")
        elif url.startswith("mysql://"):
            import pymysql  # imported lazily so tests do not need it
            from urllib.parse import urlparse, unquote, parse_qs
            u = urlparse(url)
            opts = {k: v[-1].lower() for k, v in parse_qs(u.query).items()}
            ssl = None
            if opts.get("ssl") in ("1", "true", "required") or opts.get("ssl-mode") in ("required", "verify_identity"):
                import certifi       # cloud databases such as TiDB Cloud accept encrypted connections only
                ssl = {"ca": certifi.where()}
            self.kind = "mysql"
            self.conn = pymysql.connect(
                host=u.hostname, port=u.port or 3306, user=unquote(u.username or ""),
                password=unquote(u.password or ""), database=u.path.lstrip("/"),
                charset="utf8mb4", cursorclass=pymysql.cursors.DictCursor, autocommit=False,
                ssl=ssl, connect_timeout=15)
        else:
            raise ValueError("DATABASE_URL must start with sqlite:/// or mysql://")

    def _sql(self, sql):
        return sql.replace("?", "%s") if self.kind == "mysql" else sql

    def query(self, sql, params=(), one=False):
        cur = self.conn.cursor()
        cur.execute(self._sql(sql), params)
        rows = cur.fetchall()
        rows = [dict(r) for r in rows]
        cur.close()
        return (rows[0] if rows else None) if one else rows

    def execute(self, sql, params=()):
        cur = self.conn.cursor()
        cur.execute(self._sql(sql), params)
        last = cur.lastrowid
        cur.close()
        return last

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def close(self):
        self.conn.close()


def get_db():
    if "db" not in g:
        g.db = Database(current_app.config["DATABASE_URL"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


IMAGE_STORE_MYSQL = """CREATE TABLE IF NOT EXISTS image_store (
    name        VARCHAR(40) PRIMARY KEY,
    data        MEDIUMBLOB NOT NULL,
    created_at  DATETIME NOT NULL
) ENGINE=InnoDB"""
IMAGE_STORE_SQLITE = ("CREATE TABLE IF NOT EXISTS image_store (name VARCHAR(40) PRIMARY KEY, "
                      "data BLOB NOT NULL, created_at DATETIME NOT NULL)")
SCHEMA_MYSQL_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schema_mysql.sql")


def _create_mysql_schema(db):
    """Create every table in an empty MySQL/TiDB database from schema_mysql.sql."""
    with open(SCHEMA_MYSQL_FILE, encoding="utf-8") as f:
        text = "\n".join(line.split("--")[0] for line in f.read().splitlines())
    for stmt in (s.strip() for s in text.split(";")):
        if stmt and not stmt.upper().startswith(("CREATE DATABASE", "USE ")):
            db.execute(stmt)


def migrate(url):
    """Bring an existing database up to the current schema (adds missing columns and tables)."""
    db = Database(url)
    try:
        if db.kind == "mysql":
            has_user = db.query("SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() "
                                "AND TABLE_NAME = 'user'", one=True)["n"]
            if not has_user:
                _create_mysql_schema(db)
        for table, col, ddl in NEW_COLUMNS:
            if db.kind == "mysql":
                exists = db.query("SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
                                  "AND TABLE_NAME = ? AND COLUMN_NAME = ?", (table, col), one=True)["n"]
            else:
                exists = any(r["name"] == col for r in db.query(f"PRAGMA table_info({table})"))
            if not exists:
                db.execute(f"ALTER TABLE `{table}` ADD COLUMN {col} {ddl}" if db.kind == "mysql"
                           else f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        if db.kind == "mysql":
            db.execute(ANNOUNCEMENT_MYSQL)
            db.execute(PASSWORD_RESET_MYSQL)
            db.execute(EMAIL_VERIFICATION_MYSQL)
            db.execute(AUDIT_LOG_MYSQL)
            db.execute(IMAGE_STORE_MYSQL)
        else:
            db.execute(IMAGE_STORE_SQLITE)
            db.conn.executescript(EXTRA_SQLITE_TABLES)
            db.execute("CREATE TABLE IF NOT EXISTS password_reset (reset_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                       "user_id INTEGER NOT NULL REFERENCES user(user_id) ON DELETE CASCADE, code_hash VARCHAR(255) NOT NULL, "
                       "expires_at DATETIME NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0, "
                       "created_at DATETIME NOT NULL)")
        db.commit()
    finally:
        db.close()


def init_sqlite(url):
    path = url[len("sqlite:///"):]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA_SQLITE)
    conn.commit()
    conn.close()
