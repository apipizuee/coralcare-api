-- CoralCare MySQL schema (matches proposal Section 5.3.2, Tables 5.7-5.10)
CREATE DATABASE IF NOT EXISTS coralcare CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE coralcare;

CREATE TABLE IF NOT EXISTS `user` (
    user_id           INT AUTO_INCREMENT PRIMARY KEY,
    full_name         VARCHAR(100) NOT NULL,
    email             VARCHAR(100) NOT NULL UNIQUE,
    password          VARCHAR(255) NOT NULL,          -- hashed
    phone_number      VARCHAR(20),
    registration_date DATE NOT NULL,
    account_status    VARCHAR(10) NOT NULL DEFAULT 'active',   -- 'active' or 'suspended'
    last_login        DATETIME NULL,
    email_verified    TINYINT(1) NOT NULL DEFAULT 1,       -- 0 until the e-mail code is entered
    failed_logins     INT NOT NULL DEFAULT 0,              -- wrong passwords in a row
    locked_until      DATETIME NULL,                       -- temporary lock after 5 wrong passwords
    token_version     INT NOT NULL DEFAULT 0               -- raised on password change: old tokens stop working
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `admin` (
    admin_id  INT AUTO_INCREMENT PRIMARY KEY,
    username  VARCHAR(50) NOT NULL UNIQUE,
    password  VARCHAR(255) NOT NULL,                  -- hashed
    role      VARCHAR(20) NOT NULL DEFAULT 'admin',
    failed_logins INT NOT NULL DEFAULT 0,
    locked_until  DATETIME NULL,
    token_version INT NOT NULL DEFAULT 0
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS coral_record (
    record_id   INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    image_path  VARCHAR(255) NOT NULL,
    prediction  VARCHAR(20) NOT NULL,                 -- 'Healthy Coral' or 'Bleached Coral'
    confidence  FLOAT NOT NULL,                       -- 0-1
    upload_date DATETIME NOT NULL,
    site_name   VARCHAR(100) NULL,                    -- optional name of the reef/site
    notes       VARCHAR(500) NULL,                    -- optional observer notes
    review_status  VARCHAR(20) NOT NULL DEFAULT 'Pending',  -- 'Pending', 'Verified' or 'Rejected'
    reviewed_label VARCHAR(20) NULL,                  -- label confirmed by the administrator
    review_note    VARCHAR(255) NULL,
    review_reason  VARCHAR(60) NULL,                  -- reason chosen from a fixed list by the administrator
    ai_explanation VARCHAR(400) NULL,                 -- why the model gave its result, in words
    reviewed_at    DATETIME NULL,
    CONSTRAINT fk_record_user FOREIGN KEY (user_id) REFERENCES `user`(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS coral_location (
    location_id             INT AUTO_INCREMENT PRIMARY KEY,
    record_id               INT NOT NULL UNIQUE,
    latitude                DOUBLE NULL,
    longitude               DOUBLE NULL,
    sea_surface_temperature FLOAT NULL,               -- degrees Celsius
    CONSTRAINT fk_location_record FOREIGN KEY (record_id) REFERENCES coral_record(record_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS announcement (
    announcement_id INT AUTO_INCREMENT PRIMARY KEY,
    admin_id        INT NULL,
    title           VARCHAR(120) NOT NULL,
    message         VARCHAR(1000) NOT NULL,
    level           VARCHAR(10) NOT NULL DEFAULT 'Info',  -- 'Info', 'Warning' or 'Alert'
    is_active       TINYINT(1) NOT NULL DEFAULT 1,
    created_at      DATETIME NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS password_reset (
    reset_id    INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    code_hash   VARCHAR(255) NOT NULL,                -- hashed 6-digit code
    expires_at  DATETIME NOT NULL,                    -- 15 minutes after the request
    attempts    INT NOT NULL DEFAULT 0,               -- wrong codes entered (max 5)
    used        TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL,
    CONSTRAINT fk_reset_user FOREIGN KEY (user_id) REFERENCES `user`(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS email_verification (
    verification_id INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    code_hash   VARCHAR(255) NOT NULL,
    expires_at  DATETIME NOT NULL,
    attempts    INT NOT NULL DEFAULT 0,
    used        TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL,
    CONSTRAINT fk_verify_user FOREIGN KEY (user_id) REFERENCES `user`(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
    log_id      INT AUTO_INCREMENT PRIMARY KEY,
    actor_role  VARCHAR(10) NULL,
    actor_id    INT NULL,
    action      VARCHAR(50) NOT NULL,                 -- e.g. LOGIN_LOCKED, RECORD_REVIEWED, USER_SUSPENDED
    target      VARCHAR(100) NULL,
    details     VARCHAR(255) NULL,
    ip_address  VARCHAR(45) NULL,
    created_at  DATETIME NOT NULL
) ENGINE=InnoDB;
