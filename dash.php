<?php
session_start();
require 'db.php';

// protect page
if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

// session timeout example (15 minutes)
$timeout = 900;
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > $timeout) {
    audit_log($pdo, 'session_timeout', $_SESSION['user_email'] ?? null, 'Session timed out.');
    session_unset(); session_destroy();
    header('Location: login.php?timeout=1'); exit;
}
$_SESSION['last_activity'] = time();

?>
<!doctype html>
<html>
<head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h2>Welcome, <?php echo htmlspecialchars($_SESSION['user_name']); ?></h2>
  <p>Your email: <?php echo htmlspecialchars($_SESSION['user_email']); ?></p>
  <p><a href="logout.php">Logout</a></p>
</body>
</html>
