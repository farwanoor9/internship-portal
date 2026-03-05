<?php
// ============================================
// check_email.php  –  AJAX Email Availability
// ============================================
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');

require_once 'db_config.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$email = trim($_POST['email'] ?? '');

// Basic server-side format check
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    echo json_encode(['available' => false, 'message' => 'Invalid email format.']);
    exit;
}

$db   = getDB();
$stmt = $db->prepare('SELECT id FROM students WHERE email = ? LIMIT 1');
$stmt->bind_param('s', $email);
$stmt->execute();
$stmt->store_result();

if ($stmt->num_rows > 0) {
    echo json_encode(['available' => false, 'message' => 'This email is already registered.']);
} else {
    echo json_encode(['available' => true,  'message' => 'Email is available.']);
}

$stmt->close();
