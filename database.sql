-- ============================================
-- UNIVERSITY INTERNSHIP PORTAL - DATABASE SCHEMA
-- ============================================

CREATE DATABASE IF NOT EXISTS internship_portal
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE internship_portal;

CREATE TABLE IF NOT EXISTS students (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    student_id      VARCHAR(20)  NOT NULL,
    full_name       VARCHAR(100) NOT NULL,
    email           VARCHAR(150) NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,
    cnic            VARCHAR(15)  NOT NULL,
    phone           VARCHAR(11)  NOT NULL,
    cgpa            DECIMAL(3,2) NOT NULL,
    department      ENUM(
                        'Computer Science',
                        'Software Engineering',
                        'Information Technology',
                        'Electrical Engineering',
                        'Mechanical Engineering',
                        'Business Administration',
                        'Mathematics',
                        'Physics'
                    ) NOT NULL,
    resume_path     VARCHAR(255) NOT NULL,
    registered_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active       TINYINT(1)   NOT NULL DEFAULT 1,

    -- Unique constraints
    UNIQUE KEY uq_student_id (student_id),
    UNIQUE KEY uq_email      (email),
    UNIQUE KEY uq_cnic       (cnic),

    -- CHECK constraints (MySQL 8.0+)
    CONSTRAINT chk_cgpa  CHECK (cgpa  >= 0.00 AND cgpa  <= 4.00),
    CONSTRAINT chk_phone CHECK (phone REGEXP '^03[0-9]{9}$'),
    CONSTRAINT chk_cnic  CHECK (cnic  REGEXP '^[0-9]{5}-[0-9]{7}-[0-9]$'),
    CONSTRAINT chk_sid   CHECK (student_id REGEXP '^[A-Z]{2}[0-9]{2}-[A-Z]{2,3}-[0-9]{3}$')
) ENGINE=InnoDB;

-- Index for fast email lookup (used in AJAX check)
CREATE INDEX idx_email ON students (email);
CREATE INDEX idx_student_id ON students (student_id);

-- ============================================
-- Audit log table for security monitoring
-- ============================================
CREATE TABLE IF NOT EXISTS registration_log (
    log_id      INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    ip_address  VARCHAR(45) NOT NULL,
    email       VARCHAR(150),
    action      ENUM('attempt','success','failed','duplicate') NOT NULL,
    detail      TEXT,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
