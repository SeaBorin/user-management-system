
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/activity-log.php";
require_once __DIR__ . "/../includes/csrf.php";

$errors = [];
$success = "";

$name = "";
$email = "";

// Generate CSRF token
$csrf_token = generateCsrfToken();

// Redirect users who are already logged in
if (isset($_SESSION["user_id"])) {
    header("Location: ../dashboard/index.php");
    exit;
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? null;

    if (
        !is_string($submitted_token) ||
        !verifyCsrfToken($submitted_token)
    ) {

        http_response_code(403);

        $errors[] = "Invalid request. Please refresh the page and try again.";

    } else {

        // Get submitted form data
        $raw_name = $_POST["name"] ?? "";
        $raw_email = $_POST["email"] ?? "";
        $password = $_POST["password"] ?? "";
        $confirm_password = $_POST["confirm_password"] ?? "";

        // Validate input types
        if (
            !is_string($raw_name) ||
            !is_string($raw_email) ||
            !is_string($password) ||
            !is_string($confirm_password)
        ) {

            $errors[] = "Invalid form information.";

        } else {

            // Clean name and email
            $name = trim($raw_name);
            $email = trim($raw_email);

            // Validate name
            if ($name === "") {

                $errors[] = "Name is required.";

            } elseif (strlen($name) > 100) {

                $errors[] = "Name cannot exceed 100 characters.";

            }

            // Validate email
            if ($email === "") {

                $errors[] = "Email is required.";

            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {

                $errors[] = "Please enter a valid email.";

            } elseif (strlen($email) > 150) {

                $errors[] = "Email cannot exceed 150 characters.";

            }

            // Validate password
            if (strlen($password) < 8) {

                $errors[] = "Password must be at least 8 characters.";

            } elseif (strlen($password) > 4096) {

                $errors[] = "Password is too long.";

            }

            // Confirm password
            if ($password !== $confirm_password) {

                $errors[] = "Passwords do not match.";

            }

        }

    }

    // Check whether email already exists
    if (empty($errors)) {

        try {

            $sql = "SELECT id FROM users WHERE email = ?";

            $stmt = mysqli_prepare($conn, $sql);

            mysqli_stmt_bind_param(
                $stmt,
                "s",
                $email
            );

            mysqli_stmt_execute($stmt);

            $result = mysqli_stmt_get_result($stmt);

            if (mysqli_num_rows($result) > 0) {

                $errors[] = "Email is already registered.";

            }

            mysqli_stmt_close($stmt);

        } catch (Throwable $e) {

            error_log(
                "Registration email check failed: "
                . $e->getMessage()
            );

            $errors[] = "Unable to process your registration. Please try again.";

        }

    }

    // Create new user account
    if (empty($errors)) {

        try {

            // Hash password
            $hashed_password = password_hash(
                $password,
                PASSWORD_DEFAULT
            );

            if ($hashed_password === false) {

                throw new RuntimeException(
                    "Password hashing failed."
                );

            }

            // Role defaults to user in the database
            $sql = "
                INSERT INTO users (name, email, password)
                VALUES (?, ?, ?)
            ";

            $stmt = mysqli_prepare($conn, $sql);

            mysqli_stmt_bind_param(
                $stmt,
                "sss",
                $name,
                $email,
                $hashed_password
            );

            mysqli_stmt_execute($stmt);

            // Get newly created user ID
            $new_user_id = mysqli_insert_id($conn);

            mysqli_stmt_close($stmt);

            // Record registration activity
            try {

                logActivity(
                    $conn,
                    (int) $new_user_id,
                    "registration",
                    "New user registered an account."
                );

            } catch (Throwable $e) {

                error_log(
                    "Registration activity logging failed: "
                    . $e->getMessage()
                );

            }

            // Registration successful
            $success = "Registration successful! You can now log in.";

            // Clear form values
            $name = "";
            $email = "";

            // Generate fresh CSRF token
            $_SESSION["csrf_token"] = bin2hex(
                random_bytes(32)
            );

            $csrf_token = $_SESSION["csrf_token"];

        } catch (mysqli_sql_exception $e) {

            error_log(
                "Registration database error: "
                . $e->getMessage()
            );

            if ($e->getCode() === 1062) {

                $errors[] = "Email is already registered.";

            } else {

                $errors[] = "Unable to create your account. Please try again.";

            }

        } catch (Throwable $e) {

            error_log(
                "Registration error: "
                . $e->getMessage()
            );

            $errors[] = "Unable to create your account. Please try again.";

        }

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Create Account | PHP Management System</title>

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

                <p>Create your account to get started.</p>

            </div>

            <div class="auth-card">

                <h2>Create Account</h2>

                <p class="auth-description">
                    Enter your information below to register.
                </p>

                <?php if (!empty($errors)): ?>

                    <div class="auth-alert auth-alert-error" role="alert">

                        <strong>Please correct the following:</strong>

                        <ul style="padding-left: 20px; margin-top: 8px;">

                            <?php foreach ($errors as $error): ?>

                                <li>
                                    <?= htmlspecialchars(
                                        $error,
                                        ENT_QUOTES,
                                        "UTF-8"
                                    ) ?>
                                </li>

                            <?php endforeach; ?>

                        </ul>

                    </div>

                <?php endif; ?>

                <?php if ($success !== ""): ?>

                    <div class="auth-alert auth-alert-success" role="status">

                        <?= htmlspecialchars(
                            $success,
                            ENT_QUOTES,
                            "UTF-8"
                        ) ?>

                        <p style="margin-top: 10px;">

                            <a href="login.php">
                                Go to Login
                            </a>

                        </p>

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

                        <label for="name">
                            Full Name
                        </label>

                        <input
                            type="text"
                            id="name"
                            name="name"
                            placeholder="Enter your full name"
                            value="<?= htmlspecialchars(
                                $name,
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>"
                            maxlength="100"
                            autocomplete="name"
                            required
                        >

                    </div>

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
                            autocomplete="email"
                            required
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
                                placeholder="Create a password"
                                minlength="8"
                                maxlength="4096"
                                autocomplete="new-password"
                                required
                            >

                            <button
                                type="button"
                                class="auth-password-toggle"
                                data-target="password"
                                aria-label="Show password"
                                aria-pressed="false"
                            >
                                Show
                            </button>

                        </div>

                        <p class="auth-password-hint">
                            Password must contain at least 8 characters.
                        </p>

                    </div>

                    <div class="form-group">

                        <label for="confirm_password">
                            Confirm Password
                        </label>

                        <div class="auth-password-wrapper">

                            <input
                                type="password"
                                id="confirm_password"
                                name="confirm_password"
                                placeholder="Enter your password again"
                                minlength="8"
                                maxlength="4096"
                                autocomplete="new-password"
                                required
                            >

                            <button
                                type="button"
                                class="auth-password-toggle"
                                data-target="confirm_password"
                                aria-label="Show password"
                                aria-pressed="false"
                            >
                                Show
                            </button>

                        </div>

                    </div>

                    <button type="submit" class="auth-submit">
                        Create Account
                    </button>

                </form>

                <div class="auth-links">

                    Already have an account?

                    <a href="login.php">
                        Sign In
                    </a>

                </div>

            </div>

            <p class="security-note">
                Secure registration · Password encryption · CSRF protection
            </p>

        </div>

    </div>

    <script src="../assets/js/auth.js"></script>

</body>

</html>
