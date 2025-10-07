<?php
// db.php
declare(strict_types=1);

$DB_HOST = '127.0.0.1';
$DB_NAME = 'secure_portal';
$DB_USER = 'root';
$DB_PASS = ''; // set if you have a password

$options = [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
];

try {
    $pdo = new PDO("mysql:host=$DB_HOST;dbname=$DB_NAME;charset=utf8mb4", $DB_USER, $DB_PASS, $options);
} catch (PDOException $e) {
    // In a production app, do not echo DB errors. Log them securely.
    die("Database connection failed.");
}

/**
 * Log security/audit events.
 * event_type examples: registration_success, registration_failure, login_success, login_failure, captcha_failed, invalid_input
 */
function audit_log(PDO $pdo, string $event_type, ?string $email = null, ?string $details = null): void {
    $sql = "INSERT INTO audit_logs (event_type, ip, email_involved, details) VALUES (:event_type, :ip, :email, :details)";
    $stmt = $pdo->prepare($sql);
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $stmt->execute([
        ':event_type' => $event_type,
        ':ip' => $ip,
        ':email' => $email,
        ':details' => $details
    ]);
}
