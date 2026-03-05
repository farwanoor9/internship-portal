<?php
// ============================================
// register.php  –  Server-Side Form Handler
// ============================================
require_once 'db_config.php';
session_start();

$errors  = [];
$success = false;

// ── Helper: sanitize output (XSS prevention) ──────────────────────────────
function xss(string $val): string {
    return htmlspecialchars($val, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

// ── Helper: log registration attempt ──────────────────────────────────────
function logAttempt(string $action, string $email = '', string $detail = ''): void {
    $db = getDB();
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $stmt = $db->prepare(
        'INSERT INTO registration_log (ip_address, email, action, detail) VALUES (?,?,?,?)'
    );
    $stmt->bind_param('ssss', $ip, $email, $action, $detail);
    $stmt->execute();
    $stmt->close();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ── 1. Collect & trim inputs ───────────────────────────────────────────
    $studentId  = trim($_POST['student_id']  ?? '');
    $fullName   = trim($_POST['full_name']   ?? '');
    $email      = trim($_POST['email']       ?? '');
    $password   = $_POST['password']         ?? '';
    $confirm    = $_POST['confirm_password'] ?? '';
    $cnic       = trim($_POST['cnic']        ?? '');
    $phone      = trim($_POST['phone']       ?? '');
    $cgpa       = trim($_POST['cgpa']        ?? '');
    $department = trim($_POST['department']  ?? '');

    // ── 2. Server-side validation ──────────────────────────────────────────

    // Student ID: FA21-BCS-001 pattern
    if (!preg_match('/^[A-Z]{2}\d{2}-[A-Z]{2,3}-\d{3}$/', $studentId)) {
        $errors[] = 'Invalid Student ID format (e.g. FA21-BCS-001).';
    }

    // Full name
    if (mb_strlen($fullName) < 3 || mb_strlen($fullName) > 100) {
        $errors[] = 'Full name must be 3–100 characters.';
    }
    if (!preg_match('/^[A-Za-z\s\-\.]+$/', $fullName)) {
        $errors[] = 'Full name may only contain letters, spaces, hyphens, and dots.';
    }

    // Email
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Invalid email address.';
    }

    // Password strength
    if (strlen($password) < 8) {
        $errors[] = 'Password must be at least 8 characters.';
    }
    if (!preg_match('/[A-Z]/', $password))     { $errors[] = 'Password needs an uppercase letter.'; }
    if (!preg_match('/[a-z]/', $password))     { $errors[] = 'Password needs a lowercase letter.'; }
    if (!preg_match('/[0-9]/', $password))     { $errors[] = 'Password needs a digit.'; }
    if (!preg_match('/[\W_]/', $password))     { $errors[] = 'Password needs a special character.'; }
    if ($password !== $confirm)                { $errors[] = 'Passwords do not match.'; }

    // CNIC: 12345-1234567-1
    if (!preg_match('/^\d{5}-\d{7}-\d$/', $cnic)) {
        $errors[] = 'Invalid CNIC format (e.g. 12345-1234567-1).';
    }

    // Phone: 03XXXXXXXXX
    if (!preg_match('/^03\d{9}$/', $phone)) {
        $errors[] = 'Invalid phone number (e.g. 03001234567).';
    }

    // CGPA
    if (!is_numeric($cgpa) || (float)$cgpa < 0.00 || (float)$cgpa > 4.00) {
        $errors[] = 'CGPA must be between 0.00 and 4.00.';
    }
    $cgpaFloat = round((float)$cgpa, 2);

    // Department whitelist
    $allowedDepts = [
        'Computer Science', 'Software Engineering', 'Information Technology',
        'Electrical Engineering', 'Mechanical Engineering',
        'Business Administration', 'Mathematics', 'Physics',
    ];
    if (!in_array($department, $allowedDepts, true)) {
        $errors[] = 'Invalid department selected.';
    }

    // ── 3. File Upload Validation ──────────────────────────────────────────
    $resumePath = '';

    if (!isset($_FILES['resume']) || $_FILES['resume']['error'] === UPLOAD_ERR_NO_FILE) {
        $errors[] = 'Resume is required.';
    } elseif ($_FILES['resume']['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'File upload error (code ' . $_FILES['resume']['error'] . ').';
    } else {
        $file     = $_FILES['resume'];
        $origName = $file['name'];
        $tmpPath  = $file['tmp_name'];
        $fileSize = $file['size'];

        // a) Size check
        if ($fileSize > MAX_FILE_SIZE) {
            $errors[] = 'Resume must be smaller than 2 MB.';
        }

        // b) Extension check (NEVER trust extension alone)
        $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
        if ($ext !== 'pdf') {
            $errors[] = 'Only PDF files are allowed.';
        }

        // c) MIME type via finfo (reads actual file bytes – not HTTP header)
        $finfo    = new finfo(FILEINFO_MIME_TYPE);
        $mimeType = $finfo->file($tmpPath);
        if (!in_array($mimeType, ALLOWED_MIME, true)) {
            $errors[] = 'File content is not a valid PDF (detected: ' . xss($mimeType) . ').';
        }

        // d) Read first 4 bytes to verify PDF magic number %PDF
        $handle = fopen($tmpPath, 'rb');
        $magic  = fread($handle, 4);
        fclose($handle);
        if ($magic !== '%PDF') {
            $errors[] = 'File does not have a valid PDF signature.';
        }

        // e) Build a safe filename if no errors so far
        if (empty($errors)) {
            $safeBase   = preg_replace('/[^a-zA-Z0-9_\-]/', '', pathinfo($origName, PATHINFO_FILENAME));
            $safeBase   = substr($safeBase, 0, 50) ?: 'resume';
            $uniqueName = uniqid($safeBase . '_', true) . '.pdf';
            $destPath   = UPLOAD_DIR . $uniqueName;

            if (!move_uploaded_file($tmpPath, $destPath)) {
                $errors[] = 'Failed to save the uploaded file.';
            } else {
                // Store only relative path in DB
                $resumePath = 'uploads/' . $uniqueName;
            }
        }
    }

    // ── 4. If no validation errors → insert into DB ────────────────────────
    if (empty($errors)) {
        $db = getDB();

        // Check for duplicate student_id or email (extra safety on top of UNIQUE keys)
        $chk = $db->prepare('SELECT id FROM students WHERE student_id = ? OR email = ? OR cnic = ? LIMIT 1');
        $chk->bind_param('sss', $studentId, $email, $cnic);
        $chk->execute();
        $chk->store_result();

        if ($chk->num_rows > 0) {
            $errors[] = 'Student ID, Email, or CNIC already registered.';
            logAttempt('duplicate', $email, 'Duplicate detected');
        } else {
            // Hash password with bcrypt (cost 12)
            $hashedPw = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);

            $stmt = $db->prepare(
                'INSERT INTO students
                    (student_id, full_name, email, password_hash, cnic, phone, cgpa, department, resume_path)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->bind_param(
                'ssssssdss',
                $studentId, $fullName, $email, $hashedPw,
                $cnic, $phone, $cgpaFloat, $department, $resumePath
            );

            try {
                $stmt->execute();
                $success = true;
                logAttempt('success', $email, 'Registration successful');
            } catch (mysqli_sql_exception $e) {
                // Could be a race-condition duplicate
                $errors[] = 'Registration failed: duplicate entry or database error.';
                logAttempt('failed', $email, $e->getMessage());
            }

            $stmt->close();
        }

        $chk->close();
    } else {
        logAttempt('failed', $email, implode('; ', $errors));
    }
}

// ── 5. Redirect on success (PRG pattern) ──────────────────────────────────
if ($success) {
    header('Location: success.php');
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Internship Registration – University Portal</title>
    <link rel="stylesheet" href="css/style.css">
</head>
<body>

<div class="container">
    <div class="form-card">
        <div class="form-header">
            <div class="logo-circle">🎓</div>
            <h1>Internship Registration Portal</h1>
            <p>Fill in your details to register for the internship programme</p>
        </div>

        <?php if (!empty($errors)): ?>
        <div class="alert alert-error">
            <strong>⚠ Please fix the following errors:</strong>
            <ul>
                <?php foreach ($errors as $err): ?>
                    <li><?= xss($err) ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
        <?php endif; ?>

        <form method="POST" action="register.php" enctype="multipart/form-data" id="regForm" novalidate>

            <!-- ── Row 1 ───────────────────────────────────── -->
            <div class="form-row">
                <div class="form-group">
                    <label for="student_id">Student ID <span class="req">*</span></label>
                    <input type="text" id="student_id" name="student_id"
                           placeholder="FA21-BCS-001"
                           value="<?= xss($_POST['student_id'] ?? '') ?>"
                           maxlength="20" required>
                    <span class="hint">Format: FA21-BCS-001</span>
                    <span class="error-msg" id="err_student_id"></span>
                </div>

                <div class="form-group">
                    <label for="full_name">Full Name <span class="req">*</span></label>
                    <input type="text" id="full_name" name="full_name"
                           placeholder="Muhammad Ali Khan"
                           value="<?= xss($_POST['full_name'] ?? '') ?>"
                           maxlength="100" required>
                    <span class="error-msg" id="err_full_name"></span>
                </div>
            </div>

            <!-- ── Row 2 ───────────────────────────────────── -->
            <div class="form-row">
                <div class="form-group">
                    <label for="email">Email Address <span class="req">*</span></label>
                    <input type="email" id="email" name="email"
                           placeholder="student@university.edu.pk"
                           value="<?= xss($_POST['email'] ?? '') ?>"
                           maxlength="150" required>
                    <span class="error-msg" id="err_email"></span>
                    <span class="hint" id="email_status"></span>
                </div>

                <div class="form-group">
                    <label for="cnic">CNIC <span class="req">*</span></label>
                    <input type="text" id="cnic" name="cnic"
                           placeholder="12345-1234567-1"
                           value="<?= xss($_POST['cnic'] ?? '') ?>"
                           maxlength="15" required>
                    <span class="hint">Format: 12345-1234567-1</span>
                    <span class="error-msg" id="err_cnic"></span>
                </div>
            </div>

            <!-- ── Row 3 ───────────────────────────────────── -->
            <div class="form-row">
                <div class="form-group">
                    <label for="password">Password <span class="req">*</span></label>
                    <div class="pw-wrap">
                        <input type="password" id="password" name="password"
                               placeholder="Min 8 chars, upper, lower, digit, symbol"
                               maxlength="128" required>
                        <button type="button" class="toggle-pw" data-target="password">👁</button>
                    </div>
                    <div class="strength-bar"><div id="strength_fill"></div></div>
                    <span class="hint" id="strength_label"></span>
                    <span class="error-msg" id="err_password"></span>
                </div>

                <div class="form-group">
                    <label for="confirm_password">Confirm Password <span class="req">*</span></label>
                    <div class="pw-wrap">
                        <input type="password" id="confirm_password" name="confirm_password"
                               placeholder="Re-enter password"
                               maxlength="128" required>
                        <button type="button" class="toggle-pw" data-target="confirm_password">👁</button>
                    </div>
                    <span class="error-msg" id="err_confirm"></span>
                </div>
            </div>

            <!-- ── Row 4 ───────────────────────────────────── -->
            <div class="form-row">
                <div class="form-group">
                    <label for="phone">Phone Number <span class="req">*</span></label>
                    <input type="text" id="phone" name="phone"
                           placeholder="03001234567"
                           value="<?= xss($_POST['phone'] ?? '') ?>"
                           maxlength="11" required>
                    <span class="hint">Format: 03XXXXXXXXX</span>
                    <span class="error-msg" id="err_phone"></span>
                </div>

                <div class="form-group">
                    <label for="cgpa">CGPA <span class="req">*</span></label>
                    <input type="number" id="cgpa" name="cgpa"
                           placeholder="3.50"
                           value="<?= xss($_POST['cgpa'] ?? '') ?>"
                           min="0" max="4" step="0.01" required>
                    <span class="hint">Between 0.00 – 4.00</span>
                    <span class="error-msg" id="err_cgpa"></span>
                </div>
            </div>

            <!-- ── Row 5 ───────────────────────────────────── -->
            <div class="form-row">
                <div class="form-group">
                    <label for="department">Department <span class="req">*</span></label>
                    <select id="department" name="department" required>
                        <option value="">— Select Department —</option>
                        <?php
                        $depts = [
                            'Computer Science','Software Engineering','Information Technology',
                            'Electrical Engineering','Mechanical Engineering',
                            'Business Administration','Mathematics','Physics',
                        ];
                        foreach ($depts as $d) {
                            $sel = (($_POST['department'] ?? '') === $d) ? 'selected' : '';
                            echo "<option value=\"".xss($d)."\" $sel>".xss($d)."</option>";
                        }
                        ?>
                    </select>
                    <span class="error-msg" id="err_department"></span>
                </div>

                <div class="form-group">
                    <label for="resume">Resume (PDF, max 2 MB) <span class="req">*</span></label>
                    <input type="file" id="resume" name="resume" accept=".pdf" required>
                    <span class="hint" id="file_info"></span>
                    <span class="error-msg" id="err_resume"></span>
                </div>
            </div>

            <button type="submit" class="btn-submit" id="submitBtn">
                <span>Register Now</span>
            </button>
        </form>
    </div>
</div>

<script src="js/validate.js"></script>
</body>
</html>
