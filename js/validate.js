/**
 * validate.js  –  Part A: Client-Side Validation + AJAX Email Check
 * University Internship Registration Portal
 */

"use strict";

// ── Regex patterns ────────────────────────────────────────────────────────
const PATTERNS = {
    studentId : /^[A-Z]{2}\d{2}-[A-Z]{2,3}-\d{3}$/,
    email     : /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    cnic      : /^\d{5}-\d{7}-\d$/,
    phone     : /^03\d{9}$/,
};

// ── Utility: show / clear error ───────────────────────────────────────────
function showError(id, msg) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = msg;
    el.style.display = msg ? 'block' : 'none';
}
function clearError(id) { showError(id, ''); }

function markField(input, valid) {
    input.classList.toggle('valid',   valid);
    input.classList.toggle('invalid', !valid);
}

// ── Password strength ─────────────────────────────────────────────────────
function checkStrength(pw) {
    let score = 0;
    if (pw.length >= 8)          score++;
    if (/[A-Z]/.test(pw))        score++;
    if (/[a-z]/.test(pw))        score++;
    if (/[0-9]/.test(pw))        score++;
    if (/[\W_]/.test(pw))        score++;
    return score;
}

const fill   = document.getElementById('strength_fill');
const slabel = document.getElementById('strength_label');

function updateStrengthBar(pw) {
    const score = checkStrength(pw);
    const pct   = (score / 5) * 100;
    fill.style.width = pct + '%';
    const levels = ['', 'Very Weak 🔴', 'Weak 🟠', 'Fair 🟡', 'Strong 🟢', 'Very Strong 💪'];
    const colors = ['#ccc', '#e74c3c', '#e67e22', '#f1c40f', '#2ecc71', '#27ae60'];
    fill.style.background = colors[score] || '#ccc';
    slabel.textContent    = levels[score] || '';
}

// ── Individual validators ─────────────────────────────────────────────────
function validateStudentId() {
    const el  = document.getElementById('student_id');
    const val = el.value.trim().toUpperCase();
    el.value  = val;
    if (!val) {
        showError('err_student_id', 'Student ID is required.');
        markField(el, false); return false;
    }
    if (!PATTERNS.studentId.test(val)) {
        showError('err_student_id', 'Format must be: FA21-BCS-001');
        markField(el, false); return false;
    }
    clearError('err_student_id'); markField(el, true); return true;
}

function validateFullName() {
    const el  = document.getElementById('full_name');
    const val = el.value.trim();
    if (val.length < 3) {
        showError('err_full_name', 'Full name must be at least 3 characters.');
        markField(el, false); return false;
    }
    if (!/^[A-Za-z\s\-\.]+$/.test(val)) {
        showError('err_full_name', 'Only letters, spaces, hyphens, and dots allowed.');
        markField(el, false); return false;
    }
    clearError('err_full_name'); markField(el, true); return true;
}

// AJAX email check (debounced)
let emailTimer;
function validateEmail() {
    const el  = document.getElementById('email');
    const val = el.value.trim();

    if (!val) {
        showError('err_email', 'Email is required.');
        markField(el, false); return false;
    }
    if (!PATTERNS.email.test(val)) {
        showError('err_email', 'Enter a valid email address.');
        markField(el, false); return false;
    }

    clearError('err_email');
    document.getElementById('email_status').textContent = '⏳ Checking…';

    clearTimeout(emailTimer);
    emailTimer = setTimeout(() => {
        const fd = new FormData();
        fd.append('email', val);

        fetch('check_email.php', { method: 'POST', body: fd })
            .then(r => r.json())
            .then(data => {
                const statusEl = document.getElementById('email_status');
                if (data.available) {
                    statusEl.textContent = '✅ ' + data.message;
                    statusEl.style.color = '#27ae60';
                    markField(el, true);
                } else {
                    statusEl.textContent = '❌ ' + data.message;
                    statusEl.style.color = '#e74c3c';
                    showError('err_email', data.message);
                    markField(el, false);
                }
            })
            .catch(() => {
                document.getElementById('email_status').textContent = '⚠ Could not check email.';
            });
    }, 600);

    return true;
}

function validatePassword() {
    const el  = document.getElementById('password');
    const val = el.value;
    updateStrengthBar(val);

    if (!val) {
        showError('err_password', 'Password is required.');
        markField(el, false); return false;
    }
    if (val.length < 8) {
        showError('err_password', 'Minimum 8 characters required.');
        markField(el, false); return false;
    }
    if (!/[A-Z]/.test(val)) {
        showError('err_password', 'Include at least one uppercase letter.');
        markField(el, false); return false;
    }
    if (!/[a-z]/.test(val)) {
        showError('err_password', 'Include at least one lowercase letter.');
        markField(el, false); return false;
    }
    if (!/[0-9]/.test(val)) {
        showError('err_password', 'Include at least one digit.');
        markField(el, false); return false;
    }
    if (!/[\W_]/.test(val)) {
        showError('err_password', 'Include at least one special character (!@#$…).');
        markField(el, false); return false;
    }

    clearError('err_password'); markField(el, true);
    validateConfirm();   // re-check confirm when password changes
    return true;
}

function validateConfirm() {
    const pw  = document.getElementById('password').value;
    const el  = document.getElementById('confirm_password');
    const val = el.value;

    if (!val) {
        showError('err_confirm', 'Please confirm your password.');
        markField(el, false); return false;
    }
    if (val !== pw) {
        showError('err_confirm', 'Passwords do not match.');
        markField(el, false); return false;
    }
    clearError('err_confirm'); markField(el, true); return true;
}

function validateCnic() {
    const el  = document.getElementById('cnic');
    const val = el.value.trim();

    if (!val) {
        showError('err_cnic', 'CNIC is required.');
        markField(el, false); return false;
    }
    if (!PATTERNS.cnic.test(val)) {
        showError('err_cnic', 'Format: 12345-1234567-1');
        markField(el, false); return false;
    }
    clearError('err_cnic'); markField(el, true); return true;
}

function validatePhone() {
    const el  = document.getElementById('phone');
    const val = el.value.trim();

    if (!val) {
        showError('err_phone', 'Phone number is required.');
        markField(el, false); return false;
    }
    if (!PATTERNS.phone.test(val)) {
        showError('err_phone', 'Format: 03XXXXXXXXX (11 digits, starts with 03).');
        markField(el, false); return false;
    }
    clearError('err_phone'); markField(el, true); return true;
}

function validateCgpa() {
    const el  = document.getElementById('cgpa');
    const val = parseFloat(el.value);

    if (isNaN(val)) {
        showError('err_cgpa', 'CGPA is required.');
        markField(el, false); return false;
    }
    if (val < 0 || val > 4.00) {
        showError('err_cgpa', 'CGPA must be between 0.00 and 4.00.');
        markField(el, false); return false;
    }
    clearError('err_cgpa'); markField(el, true); return true;
}

function validateDepartment() {
    const el  = document.getElementById('department');
    if (!el.value) {
        showError('err_department', 'Please select a department.');
        markField(el, false); return false;
    }
    clearError('err_department'); markField(el, true); return true;
}

function validateResume() {
    const el   = document.getElementById('resume');
    const info = document.getElementById('file_info');

    if (!el.files || !el.files[0]) {
        showError('err_resume', 'Resume upload is required.');
        markField(el, false); return false;
    }

    const file = el.files[0];
    const ext  = file.name.split('.').pop().toLowerCase();

    if (ext !== 'pdf') {
        showError('err_resume', 'Only PDF files are accepted.');
        markField(el, false); return false;
    }
    if (file.size > 2 * 1024 * 1024) {
        showError('err_resume', 'File must be smaller than 2 MB.');
        markField(el, false); return false;
    }

    const sizeMB = (file.size / (1024 * 1024)).toFixed(2);
    info.textContent = `✅ ${file.name} (${sizeMB} MB)`;
    clearError('err_resume'); markField(el, true); return true;
}

// ── Attach live listeners ─────────────────────────────────────────────────
document.getElementById('student_id')      .addEventListener('blur',  validateStudentId);
document.getElementById('full_name')        .addEventListener('blur',  validateFullName);
document.getElementById('email')            .addEventListener('input', validateEmail);
document.getElementById('password')         .addEventListener('input', validatePassword);
document.getElementById('confirm_password') .addEventListener('input', validateConfirm);
document.getElementById('cnic')             .addEventListener('blur',  validateCnic);
document.getElementById('phone')            .addEventListener('blur',  validatePhone);
document.getElementById('cgpa')             .addEventListener('blur',  validateCgpa);
document.getElementById('department')       .addEventListener('change',validateDepartment);
document.getElementById('resume')           .addEventListener('change',validateResume);

// ── Toggle password visibility ────────────────────────────────────────────
document.querySelectorAll('.toggle-pw').forEach(btn => {
    btn.addEventListener('click', () => {
        const inp  = document.getElementById(btn.dataset.target);
        inp.type   = inp.type === 'password' ? 'text' : 'password';
        btn.textContent = inp.type === 'password' ? '👁' : '🙈';
    });
});

// ── Form submit: run all validations ─────────────────────────────────────
document.getElementById('regForm').addEventListener('submit', function (e) {
    const valid = [
        validateStudentId(),
        validateFullName(),
        validateCnic(),
        validatePhone(),
        validateCgpa(),
        validateDepartment(),
        validatePassword(),
        validateConfirm(),
        validateResume(),
    ].every(Boolean);

    // Email check (synchronous check since AJAX result already shown)
    const emailEl     = document.getElementById('email');
    const emailStatus = document.getElementById('email_status').textContent;
    const emailOk     = PATTERNS.email.test(emailEl.value.trim()) &&
                        !emailStatus.startsWith('❌');

    if (!valid || !emailOk) {
        e.preventDefault();
        // Scroll to first error
        const firstInvalid = document.querySelector('.invalid');
        if (firstInvalid) firstInvalid.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
});
