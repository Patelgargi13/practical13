<?php
// login.php
session_start();
require 'db.php';

$errors = [];

function sanitize_str(?string $s): string { return trim(htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8')); }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = filter_var($_POST['email'] ?? '', FILTER_SANITIZE_EMAIL);
    $password = $_POST['password'] ?? '';
    $captcha = $_POST['captcha'] ?? '';

    // Minimal validation
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'Valid email required.';
    if ($password === '') $errors[] = 'Password required.';

    // CAPTCHA check (optional on login)
    if (!isset($_SESSION['captcha_text']) || strcasecmp($_SESSION['captcha_text'], $captcha) !== 0) {
        $errors[] = 'CAPTCHA mismatch.';
        audit_log($pdo, 'captcha_failed', $email, 'Captcha mismatch on login.');
    }

    if (empty($errors)) {
        try {
            $stmt = $pdo->prepare('SELECT id, email, fullname, password_hash FROM users WHERE email = :email LIMIT 1');
            $stmt->execute([':email'=>$email]);
            $user = $stmt->fetch();
            if ($user && password_verify($password, $user['password_hash'])) {
                // Successful login
                session_regenerate_id(true);
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['user_email'] = $user['email'];
                $_SESSION['user_name'] = $user['fullname'];
                // Optional: record last login time in DB (not shown)
                audit_log($pdo, 'login_success', $email, 'User logged in.');
                // clear captcha after success
                unset($_SESSION['captcha_text']);
                header('Location: dashboard.php');
                exit;
            } else {
                $errors[] = 'Invalid credentials.';
                audit_log($pdo, 'login_failure', $email, 'Invalid credentials.');
            }
        } catch (Exception $e) {
            $errors[] = 'Unexpected error. Try later.';
            audit_log($pdo, 'login_failure', $email, 'Exception: '.$e->getMessage());
        }
    } else {
        audit_log($pdo, 'login_failure', $email, implode('; ', $errors));
    }
}
?>
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Login — Secure App</title>
<style>
body{font-family:Arial;background:#f7f9fc;padding:20px}
.form{max-width:420px;margin:20px auto;background:#fff;padding:18px;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,0.06)}
input,button{width:100%;padding:10px;margin:8px 0;border-radius:6px;border:1px solid #ddd}
button{background:#0d6efd;color:#fff;border:none}
.err{color:#b00020;background:#fff0f0;padding:8px;border-radius:6px}
</style>
</head>
<body>
<div class="form">
  <h2>Login</h2>
  <?php if($errors): ?><div class="err"><?php echo implode('<br>', array_map('htmlspecialchars',$errors)); ?></div><?php endif; ?>

  <form method="post">
    <input name="email" placeholder="Email" type="email" required>
    <input name="password" placeholder="Password" type="password" required>

    <div style="display:flex;gap:10px;align-items:center">
      <img src="captcha.php" alt="CAPTCHA" style="height:46px;border:1px solid #ddd;border-radius:6px">
      <input name="captcha" placeholder="Enter CAPTCHA" required style="flex:1">
    </div>

    <button type="submit">Login</button>
  </form>
  <p style="font-size:0.9em">No account? <a href="register.php">Register</a></p>
</div>
</body>
</html>
