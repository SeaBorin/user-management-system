
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/activity-log.php";
require_once __DIR__ . "/../includes/csrf.php";

// Only allow POST requests
if ($_SERVER["REQUEST_METHOD"] !== "POST") {

    http_response_code(405);
    exit("Method not allowed.");

}

// Verify CSRF token
$token = $_POST["csrf_token"] ?? "";

if (!verifyCsrfToken($token)) {

    http_response_code(403);
    exit("Invalid security token.");

}

// Get logged-in user ID
$user_id = isset($_SESSION["user_id"])
    ? (int) $_SESSION["user_id"]
    : null;

// Record logout activity
if ($user_id !== null) {

    try {

        logActivity(
            $conn,
            $user_id,
            "logout",
            "User logged out of the system."
        );

    } catch (Throwable $e) {

        error_log(
            "Logout activity logging failed: " . $e->getMessage()
        );

    }

}

// Clear all session variables
$_SESSION = [];

// Delete the session cookie
if (ini_get("session.use_cookies")) {

    $params = session_get_cookie_params();

    setcookie(
        session_name(),
        "",
        [
            "expires" => time() - 42000,
            "path" => $params["path"],
            "domain" => $params["domain"],
            "secure" => $params["secure"],
            "httponly" => $params["httponly"],
            "samesite" => $params["samesite"]
        ]
    );

}

// Destroy the session
session_destroy();

// Redirect to login page
header("Location: login.php");
exit;

