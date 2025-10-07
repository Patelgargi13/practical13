<?php
// register.php
session_start();
require 'db.php';

$errors = [];
$success = '';

function sanitize_str(?string $s): string {
    return trim(htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // server-side validation & sanitization
    $fullname = sanitize_str($_POST['fullname'] ?? '');
    $email    = filter_var($_POST['email'] ?? '', FILTER_SANITIZE_EMAIL);
    $password = $_POST['password'] ?? '';
    $confirm  = $_POST['confirm_password'] ?? '';
    $captcha  = $_POST['captcha'] ?? '';

    // validate
    if ($fullname === '') $errors[] = 'Full name is required.';
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'Valid email is required.';
    if (strlen($password) < 8) $errors[] = 'Password must be at least 8 characters.';
    if ($password !== $confirm) $errors[] = 'Passwords do not match.';

    // check captcha
    if (!isset($_SESSION['captcha_text']) || strcasecmp($_SESSION['captcha_text'], $captcha) !== 0) {
        $errors[] = 'CAPTCHA did not match.';
        audit_log($pdo, 'captcha_failed', $email, 'Captcha mismatch at registration.');
    }

    if (empty($errors)) {
        try {
            // check email uniqueness
            $stmt = $pdo->prepare('SELECT id FROM users WHERE email = :email LIMIT 1');
            $stmt->execute([':email' => $email]);
            if ($stmt->fetch()) {
                $errors[] = 'An account with this email already exists.';
                audit_log($pdo, 'registration_failure', $email, 'Email already exists.');
            } else {
                // hash password securely
                $pw_hash = password_hash($password, PASSWORD_DEFAULT);
                $ins = $pdo->prepare('INSERT INTO users (fullname, email, password_hash) VALUES (:fullname, :email, :pw)');
                $ins->execute([':fullname'=>$fullname, ':email'=>$email, ':pw'=>$pw_hash]);

                audit_log($pdo, 'registration_success', $email, 'User registered successfully.');
                $success = 'Registration successful. You may now <a href="login.php">login</a>.';
                // clear captcha so it cannot be reused
                unset($_SESSION['captcha_text']);
            }
        } catch (Exception $e) {
            // do not reveal DB error to user
            $errors[] = 'Unexpected error occurred, please try later.';
            audit_log($pdo, 'registration_failure', $email, 'Exception: ' . $e->getMessage());
        }
    } else {
        // log validation failure (optional)
        audit_log($pdo, 'registration_failure', $email, implode('; ', $errors));
    }
}
?>
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Register — Secure App</title>
<style>
/* Minimal styling */
body{font-family:Arial;background:#f7f9fc;padding:20px}
.form {max-width:420px;margin:20px auto;background:#fff;padding:18px;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,0.06)}
input,button{width:100%;padding:10px;margin:8px 0;border-radius:6px;border:1px solid #ddd}
button{background:#0d6efd;color:#fff;border:none}
.err{color:#b00020;background:#fff0f0;padding:8px;border-radius:6px}
.ok{color:#0f5132;background:#e6ffef;padding:8px;border-radius:6px}
.small{font-size:0.9em;color:#666}
</style>
<script>
/* Front-end validation (Regex) */
function validateForm(e){
  const fullname = document.getElementById('fullname').value.trim();
  const email = document.getElementById('email').value.trim();
  const pw = document.getElementById('password').value;
  const conf = document.getElementById('confirm_password').value;
  let errors = [];
  if (fullname.length < 2) errors.push('Full name must be at least 2 characters.');
  const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/i;
  if (!emailRe.test(email)) errors.push('Enter a valid email.');
  if (pw.length < 8) errors.push('Password at least 8 characters.');
  const pwRe = /[A-Z]/; if (!pwRe.test(pw)) errors.push('Password should include an uppercase letter.');
  if (pw !== conf) errors.push('Passwords do not match.');
  if (errors.length) {
    e.preventDefault();
    const out = document.getElementById('clientErrors');
    out.innerHTML = errors.map(s=>`<div>${s}</div>`).join('');
    out.style.display = 'block';
    return false;
  }
  return true;
}
</script>
</head>
<body>
<div class="form">
  <h2>Create account</h2>

  <?php if(!empty($errors)): ?>
    <div class="err"><?php echo implode('<br>', array_map('htmlspecialchars', $errors)); ?></div>
  <?php endif; ?>
  <?php if($success): ?>
    <div class="ok"><?php echo $success; ?></div>
  <?php endif; ?>

  <div id="clientErrors" class="err" style="display:none"></div>

  <form method="post" onsubmit="return validateForm(event)">
    <input id="fullname" name="fullname" placeholder="Full name" required value="<?php echo isset($fullname)?htmlspecialchars($fullname):''; ?>">
    <input id="email" name="email" placeholder="Email" type="email" required value="<?php echo isset($email)?htmlspecialchars($email):''; ?>">

    <input id="password" name="password" placeholder="Password" type="password" required>
    <input id="confirm_password" name="confirm_password" placeholder="Confirm password" type="password" required>

    <div style="display:flex;gap:10px;align-items:center">
      <img src="captcha.php" alt="CAPTCHA" style="height:46px;border:1px solid #ddd;border-radius:6px">
      <input name="captcha" placeholder="Enter CAPTCHA" required style="flex:1">
    </div>
    <div class="small">Password must be ≥8 chars and include an uppercase letter.</div>

    <button type="submit">Register</button>
  </form>
  <p class="small">Already have an account? <a href="login.php">Login</a></p>
</div>
</body>
</html>
