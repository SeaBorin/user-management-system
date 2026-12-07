
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/activity-log.php";
require_once __DIR__ . "/../includes/csrf.php";

$error = "";
$email = "";

// Login rate limit settings
$max_attempts = 5;
$lockout_minutes = 15;

// Generate CSRF token
$csrf_token = generateCsrfToken();

// Get visitor IP address
$ip_address = $_SERVER["REMOTE_ADDR"] ?? "";

if (!filter_var($ip_address, FILTER_VALIDATE_IP)) {
    http_response_code(400);
    exit("Unable to verify your connection.");
}

// Redirect users who are already logged in
if (isset($_SESSION["user_id"])) {
    header("Location: ../dashboard/index.php");
    exit;
}

// Process login form
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? null;

    if (
        !is_string($submitted_token) ||
        !verifyCsrfToken($submitted_token)
    ) {

        http_response_code(403);

        $error = "Invalid request. Please refresh the page and try again.";

    } else {

        $raw_email = $_POST["email"] ?? "";
        $password = $_POST["password"] ?? "";

        // Validate input types
        if (!is_string($raw_email) || !is_string($password)) {

            $error = "Invalid login information.";

        } else {

            $email = trim($raw_email);

            if ($email === "" || $password === "") {

                $error = "Please enter your email and password.";

            } elseif (strlen($email) > 150) {

                $error = "Invalid email or password.";

            } else {

                try {

                    // Check existing login attempts
                    $attempt_sql = "
                        SELECT
                            attempts,
                            first_attempt_at,
                            blocked_until,
                            (
                                blocked_until IS NOT NULL
                                AND blocked_until > NOW()
                            ) AS is_blocked,
                            (
                                first_attempt_at <=
                                DATE_SUB(
                                    NOW(),
                                    INTERVAL 15 MINUTE
                                )
                            ) AS window_expired
                        FROM login_attempts
                        WHERE ip_address = ?
                    ";

                    $attempt_stmt = mysqli_prepare(
                        $conn,
                        $attempt_sql
                    );

                    mysqli_stmt_bind_param(
                        $attempt_stmt,
                        "s",
                        $ip_address
                    );

                    mysqli_stmt_execute($attempt_stmt);

                    $attempt_result = mysqli_stmt_get_result(
                        $attempt_stmt
                    );

                    $attempt_data = mysqli_fetch_assoc(
                        $attempt_result
                    );

                    mysqli_stmt_close($attempt_stmt);

                    // Check whether IP is blocked
                    $is_blocked = false;

                    if ($attempt_data) {

                        if ((int) $attempt_data["is_blocked"] === 1) {

                            $is_blocked = true;

                        } elseif (
                            (int) $attempt_data["window_expired"] === 1
                        ) {

                            // Reset expired attempt window
                            $reset_sql = "
                                DELETE FROM login_attempts
                                WHERE ip_address = ?
                            ";

                            $reset_stmt = mysqli_prepare(
                                $conn,
                                $reset_sql
                            );

                            mysqli_stmt_bind_param(
                                $reset_stmt,
                                "s",
                                $ip_address
                            );

                            mysqli_stmt_execute($reset_stmt);
                            mysqli_stmt_close($reset_stmt);

                            $attempt_data = null;

                        } elseif (
                            (int) $attempt_data["attempts"] >= $max_attempts
                        ) {

                            $is_blocked = true;

                        }

                    }

                    if ($is_blocked) {

                        $error = "Too many failed login attempts. Please try again in 15 minutes.";

                    } else {

                        // Find user by email
                        $sql = "
                            SELECT id, name, email, password, role
                            FROM users
                            WHERE email = ?
                        ";

                        $stmt = mysqli_prepare($conn, $sql);

                        mysqli_stmt_bind_param(
                            $stmt,
                            "s",
                            $email
                        );

                        mysqli_stmt_execute($stmt);

                        $result = mysqli_stmt_get_result($stmt);

                        $user = mysqli_fetch_assoc($result);

                        mysqli_stmt_close($stmt);

                        // Verify credentials
                        if (
                            $user &&
                            password_verify($password, $user["password"])
                        ) {

                            // Reset failed login attempts
                            $delete_sql = "
                                DELETE FROM login_attempts
                                WHERE ip_address = ?
                            ";

                            $delete_stmt = mysqli_prepare(
                                $conn,
                                $delete_sql
                            );

                            mysqli_stmt_bind_param(
                                $delete_stmt,
                                "s",
                                $ip_address
                            );

                            mysqli_stmt_execute($delete_stmt);
                            mysqli_stmt_close($delete_stmt);

                            // Regenerate session ID
                            session_regenerate_id(true);

                            // Store user information
                            $_SESSION["user_id"] = (int) $user["id"];
                            $_SESSION["user_name"] = $user["name"];
                            $_SESSION["user_role"] = $user["role"];

                            // Generate fresh CSRF token
                            $_SESSION["csrf_token"] = bin2hex(
                                random_bytes(32)
                            );

                            // Record login activity
                            try {

                                logActivity(
                                    $conn,
                                    (int) $user["id"],
                                    "login",
                                    "User logged into the system."
                                );

                            } catch (Throwable $e) {

                                error_log(
                                    "Login activity logging failed: "
                                    . $e->getMessage()
                                );

                            }

                            // Redirect to dashboard
                            header("Location: ../dashboard/index.php");
                            exit;

                        } else {

                            // Record failed login attempt
                            $insert_sql = "
                                INSERT INTO login_attempts
                                (
                                    ip_address,
                                    attempts,
                                    first_attempt_at,
                                    blocked_until
                                )
                                VALUES (?, 1, NOW(), NULL)

                                ON DUPLICATE KEY UPDATE

                                    blocked_until = IF(
                                        first_attempt_at <=
                                        DATE_SUB(
                                            NOW(),
                                            INTERVAL 15 MINUTE
                                        ),
                                        NULL,
                                        IF(
                                            attempts + 1 >= 5,
                                            DATE_ADD(
                                                NOW(),
                                                INTERVAL 15 MINUTE
                                            ),
                                            NULL
                                        )
                                    ),

                                    attempts = IF(
                                        first_attempt_at <=
                                        DATE_SUB(
                                            NOW(),
                                            INTERVAL 15 MINUTE
                                        ),
                                        1,
                                        attempts + 1
                                    ),

                                    first_attempt_at = IF(
                                        first_attempt_at <=
                                        DATE_SUB(
                                            NOW(),
                                            INTERVAL 15 MINUTE
                                        ),
                                        NOW(),
                                        first_attempt_at
                                    )
                            ";

                            $insert_stmt = mysqli_prepare(
                                $conn,
                                $insert_sql
                            );

                            mysqli_stmt_bind_param(
                                $insert_stmt,
                                "s",
                                $ip_address
                            );

                            mysqli_stmt_execute($insert_stmt);
                            mysqli_stmt_close($insert_stmt);

                            // Get updated attempt information
                            $count_sql = "
                                SELECT attempts, blocked_until
                                FROM login_attempts
                                WHERE ip_address = ?
                            ";

                            $count_stmt = mysqli_prepare(
                                $conn,
                                $count_sql
                            );

                            mysqli_stmt_bind_param(
                                $count_stmt,
                                "s",
                                $ip_address
                            );

                            mysqli_stmt_execute($count_stmt);

                            $count_result = mysqli_stmt_get_result(
                                $count_stmt
                            );

                            $count_data = mysqli_fetch_assoc(
                                $count_result
                            );

                            mysqli_stmt_close($count_stmt);

                            if (!$count_data) {

                                throw new RuntimeException(
                                    "Unable to retrieve login attempt information."
                                );

                            }

                            $current_attempts = (int) $count_data["attempts"];

                            if (
                                $count_data["blocked_until"] !== null &&
                                strtotime($count_data["blocked_until"]) > time()
                            ) {

                                $error = "Too many failed login attempts. Please try again in 15 minutes.";

                            } else {

                                $remaining = max(
                                    0,
                                    $max_attempts - $current_attempts
                                );

                                $error = "Invalid email or password. "
                                    . $remaining
                                    . " attempts remaining.";

                            }

                        }

                    }

                } catch (Throwable $e) {

                    error_log(
                        "Login authentication error: "
                        . $e->getMessage()
                    );

                    http_response_code(500);

                    $error = "Unable to process your login. Please try again later.";

                }

            }

        }

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Login | PHP Management System</title>

    <link
        rel="stylesheet"
        href="../assets/css/style.css"
    >

</head>

<body>

    <div class="auth-page">

        <div class="auth-container">

            <div class="auth-brand">

                <div class="auth-brand-icon">
                    P
                </div>

                <h1>PHP Management System</h1>

                <p>Manage your account securely.</p>

            </div>

            <div class="auth-card">

                <h2>Welcome Back</h2>

                <p class="auth-description">
                    Sign in to your account to continue.
                </p>

                <?php if (!empty($error)): ?>

                    <div
                        class="auth-alert auth-alert-error"
                        role="alert"
                    >

                        <?= htmlspecialchars(
                            $error,
                            ENT_QUOTES,
                            "UTF-8"
                        ) ?>

                    </div>

                <?php endif; ?>

                <form method="POST" action="" class="auth-form">

                    <input
                        type="hidden"
                        name="csrf_token"
                        value="<?= htmlspecialchars(
                            $csrf_token,
                            ENT_QUOTES,
                            "UTF-8"
                        ) ?>"
                    >

                    <div class="form-group">

                        <label for="email">
                            Email Address
                        </label>

                        <input
                            type="email"
                            id="email"
                            name="email"
                            placeholder="Enter your email"
                            value="<?= htmlspecialchars(
                                $email,
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>"
                            maxlength="150"
                            autocomplete="username"
                            required
                            autofocus
                        >

                    </div>

                    <div class="form-group">

                        <label for="password">
                            Password
                        </label>

                        <div class="auth-password-wrapper">

                            <input
                                type="password"
                                id="password"
                                name="password"
                                placeholder="Enter your password"
                                autocomplete="current-password"
                                required
                            >

                            <button
                                type="button"
                                class="auth-password-toggle"
                                id="togglePassword"
                                aria-label="Show password"
                                aria-pressed="false"
                            >
                                Show
                            </button>

                        </div>

                    </div>

                    <button type="submit" class="auth-submit">
                        Sign In
                    </button>

                </form>

                <div class="auth-links">

                    Don't have an account?

                    <a href="register.php">
                        Create an account
                    </a>

                </div>

            </div>

            <p class="security-note">
                Protected login · Secure session · CSRF protection
            </p>

        </div>

    </div>

    <script src="../assets/js/auth.js"></script>

</body>

</html>
