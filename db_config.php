<?php
// ============================================
// db_config.php  –  Database Configuration
// Place this file OUTSIDE your public www root
// if possible (e.g. C:/wamp64/config/db.php)
// ============================================

define('DB_HOST', 'localhost');
define('DB_USER', 'root');        // Change for production
define('DB_PASS', '');            // Change for production
define('DB_NAME', 'internship_portal');
define('DB_CHARSET', 'utf8mb4');

define('UPLOAD_DIR', __DIR__ . '/uploads/');
define('MAX_FILE_SIZE', 2 * 1024 * 1024);   // 2 MB in bytes
define('ALLOWED_MIME', ['application/pdf']);

/**
 * Returns a singleton MySQLi connection.
 */
function getDB(): mysqli {
    static $conn = null;
    if ($conn === null) {
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
        $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
        $conn->set_charset(DB_CHARSET);
    }
    return $conn;
}
