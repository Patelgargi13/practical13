<?php
session_start();
require 'db.php';
$email = $_SESSION['user_email'] ?? null;
session_unset();
session_destroy();
if ($email) audit_log($pdo, 'logout', $email, 'User logged out.');
header('Location: login.php?logged_out=1');
exit;
