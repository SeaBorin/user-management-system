
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/activity-log.php";
require_once __DIR__ . "/../includes/csrf.php";

// Check login
if (!isset($_SESSION["user_id"])) {
    header("Location: ../auth/login.php");
    exit;
}

$user_id = (int) $_SESSION["user_id"];

// Verify that the account still exists
$user_sql = "
    SELECT id, name, role, password
    FROM users
    WHERE id = ?
";

$user_stmt = mysqli_prepare($conn, $user_sql);

mysqli_stmt_bind_param(
    $user_stmt,
    "i",
    $user_id
);

mysqli_stmt_execute($user_stmt);

$user_result = mysqli_stmt_get_result($user_stmt);

$user = mysqli_fetch_assoc($user_result);

mysqli_stmt_close($user_stmt);

// Log out if account no longer exists
if (!$user) {

    $_SESSION = [];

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
                "samesite" => $params["samesite"] ?? "Lax"
            ]
        );
    }

    session_destroy();

    header("Location: ../auth/login.php");
    exit;
}

// Refresh session information
$_SESSION["user_name"] = $user["name"];
$_SESSION["user_role"] = $user["role"];

// Generate CSRF token
$csrf_token = generateCsrfToken();

$errors = [];
$success = "";

// Handle form submission
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? null;

    if (
        !is_string($submitted_token) ||
        !verifyCsrfToken($submitted_token)
    ) {

        $errors[] = "Invalid request. Please refresh the page and try again.";
    }

    // Get submitted passwords
    $current_password = $_POST["current_password"] ?? "";
    $new_password = $_POST["new_password"] ?? "";
    $confirm_password = $_POST["confirm_password"] ?? "";

    // Validate password input types
    if (
        !is_string($current_password) ||
        !is_string($new_password) ||
        !is_string($confirm_password)
    ) {

        $errors[] = "Invalid password input.";

    } else {

        // Check required fields
        if (
            $current_password === "" ||
            $new_password === "" ||
            $confirm_password === ""
        ) {

            $errors[] = "All password fields are required.";
        }

        // Check new password length
        if (
            $new_password !== "" &&
            strlen($new_password) < 8
        ) {

            $errors[] = "New password must contain at least 8 characters.";
        }

        // Check password confirmation
        if ($new_password !== $confirm_password) {

            $errors[] = "New password and confirmation do not match.";
        }

        // Prevent using the same password
        if (
            $current_password !== "" &&
            $new_password !== "" &&
            $current_password === $new_password
        ) {

            $errors[] = "Your new password must be different from your current password.";
        }
    }

    // Verify current password
    if (empty($errors)) {

        if (!password_verify($current_password, $user["password"])) {

            $errors[] = "Your current password is incorrect.";
        }
    }

    // Save new password
    if (empty($errors)) {

        try {

            // Hash new password
            $hashed_password = password_hash(
                $new_password,
                PASSWORD_DEFAULT
            );

            $update_sql = "
                UPDATE users
                SET password = ?
                WHERE id = ?
            ";

            $update_stmt = mysqli_prepare($conn, $update_sql);

            mysqli_stmt_bind_param(
                $update_stmt,
                "si",
                $hashed_password,
                $user_id
            );

            mysqli_stmt_execute($update_stmt);

            mysqli_stmt_close($update_stmt);

            // Regenerate session ID
            session_regenerate_id(true);

            // Generate a new CSRF token
            $_SESSION["csrf_token"] = bin2hex(
                random_bytes(32)
            );

            $csrf_token = $_SESSION["csrf_token"];

            // Record password change activity
            try {

                logActivity(
                    $conn,
                    $user_id,
                    "password_change",
                    "User changed their password."
                );

            } catch (Throwable $e) {

                error_log(
                    "Password activity logging failed: " .
                    $e->getMessage()
                );
            }

            $success = "Your password has been changed successfully.";

        } catch (Throwable $e) {

            error_log(
                "Password update failed: " .
                $e->getMessage()
            );

            $errors[] = "Unable to change your password. Please try again.";
        }
    }
}

// Page title
$page_title = "Change Password";

// Load shared header
require_once __DIR__ . "/../includes/header.php";

?>

<div class="page-heading">

    <div>

        <h2>Change Password</h2>

        <p>
            Update your password to keep your account secure.
        </p>

    </div>

    <a href="profile.php" class="btn btn-secondary">
        Back to My Profile
    </a>

</div>

<?php if (!empty($errors)): ?>

    <div class="alert alert-error">

        <?php foreach ($errors as $error): ?>

            <p>
                <?= htmlspecialchars(
                    $error,
                    ENT_QUOTES,
                    "UTF-8"
                ) ?>
            </p>

        <?php endforeach; ?>

    </div>

<?php endif; ?>

<?php if ($success !== ""): ?>

    <div class="alert alert-success">

        <?= htmlspecialchars(
            $success,
            ENT_QUOTES,
            "UTF-8"
        ) ?>

    </div>

<?php endif; ?>

<div class="card">

    <h3>Password Information</h3>

    <p>
        Enter your current password and choose a new password.
    </p>

    <form method="POST" action="">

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

            <label for="current_password">
                Current Password
            </label>

            <input
                type="password"
                id="current_password"
                name="current_password"
                autocomplete="current-password"
                placeholder="Enter your current password"
                required
            >

        </div>

        <div class="form-group">

            <label for="new_password">
                New Password
            </label>

            <input
                type="password"
                id="new_password"
                name="new_password"
                minlength="8"
                autocomplete="new-password"
                placeholder="Enter your new password"
                required
            >

            <small>
                Your new password must contain at least 8 characters.
            </small>

        </div>

        <div class="form-group">

            <label for="confirm_password">
                Confirm New Password
            </label>

            <input
                type="password"
                id="confirm_password"
                name="confirm_password"
                minlength="8"
                autocomplete="new-password"
                placeholder="Confirm your new password"
                required
            >

        </div>

        <div style="display: flex; gap: 10px; flex-wrap: wrap; margin-top: 25px;">

            <button type="submit" class="btn btn-primary">
                Change Password
            </button>

            <a href="profile.php" class="btn btn-secondary">
                Cancel
            </a>

        </div>

    </form>

</div>

<div class="card">

    <h3>Password Security Tips</h3>

    <ul>
        <li>Use at least 8 characters.</li>
        <li>Avoid using easily guessed passwords.</li>
        <li>Do not reuse passwords from other websites.</li>
        <li>Never share your password with anyone.</li>
    </ul>

</div>

<?php

// Load shared footer
require_once __DIR__ . "/../includes/footer.php";

?>
