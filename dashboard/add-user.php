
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

$admin_id = (int) $_SESSION["user_id"];

// Verify current user from database
$admin_sql = "
    SELECT name, role
    FROM users
    WHERE id = ?
";

$admin_stmt = mysqli_prepare($conn, $admin_sql);

mysqli_stmt_bind_param(
    $admin_stmt,
    "i",
    $admin_id
);

mysqli_stmt_execute($admin_stmt);

$admin_result = mysqli_stmt_get_result($admin_stmt);
$admin = mysqli_fetch_assoc($admin_result);

mysqli_stmt_close($admin_stmt);

// Account no longer exists
if (!$admin) {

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
$_SESSION["user_name"] = $admin["name"];
$_SESSION["user_role"] = $admin["role"];

// Admin access only
if ($admin["role"] !== "admin") {

    http_response_code(403);
    exit("Access denied. Admins only.");

}

// Generate CSRF token
$csrf_token = generateCsrfToken();

$error = "";
$success = "";

$name = "";
$email = "";
$password = "";
$role = "user";

// Handle form submission
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token
    $submitted_token = $_POST["csrf_token"] ?? null;

    if (
        !is_string($submitted_token) ||
        !verifyCsrfToken($submitted_token)
    ) {

        http_response_code(403);

        $error = "Invalid request. Please refresh the page and try again.";
    }

    if ($error === "") {

        // Validate input types
        $name_input = $_POST["name"] ?? "";
        $email_input = $_POST["email"] ?? "";
        $password_input = $_POST["password"] ?? "";
        $role_input = $_POST["role"] ?? "user";

        if (
            !is_string($name_input) ||
            !is_string($email_input) ||
            !is_string($password_input) ||
            !is_string($role_input)
        ) {

            $error = "Invalid form information.";

        } else {

            $name = trim($name_input);
            $email = trim($email_input);
            $password = $password_input;
            $role = $role_input;
        }
    }

    if ($error === "") {

        // Validate name
        if ($name === "") {

            $error = "Name is required.";

        } elseif (strlen($name) > 100) {

            $error = "Name cannot exceed 100 characters.";

        // Validate email
        } elseif ($email === "") {

            $error = "Email is required.";

        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {

            $error = "Please enter a valid email address.";

        } elseif (strlen($email) > 150) {

            $error = "Email cannot exceed 150 characters.";

        // Validate password
        } elseif (strlen($password) < 8) {

            $error = "Password must be at least 8 characters.";

        // Validate role
        } elseif (!in_array($role, ["admin", "user"], true)) {

            $error = "Invalid role selected.";

        } else {

            // Check duplicate email
            $check_sql = "
                SELECT id
                FROM users
                WHERE email = ?
            ";

            $check_stmt = mysqli_prepare($conn, $check_sql);

            mysqli_stmt_bind_param(
                $check_stmt,
                "s",
                $email
            );

            mysqli_stmt_execute($check_stmt);

            $check_result = mysqli_stmt_get_result($check_stmt);

            $email_exists = mysqli_num_rows($check_result) > 0;

            mysqli_stmt_close($check_stmt);

            if ($email_exists) {

                $error = "This email is already registered.";

            } else {

                // Hash password
                $hashed_password = password_hash(
                    $password,
                    PASSWORD_DEFAULT
                );

                // Insert new user
                $sql = "
                    INSERT INTO users (name, email, password, role)
                    VALUES (?, ?, ?, ?)
                ";

                try {

                    $stmt = mysqli_prepare($conn, $sql);

                    mysqli_stmt_bind_param(
                        $stmt,
                        "ssss",
                        $name,
                        $email,
                        $hashed_password,
                        $role
                    );

                    mysqli_stmt_execute($stmt);

                    // Get new user ID
                    $new_user_id = mysqli_insert_id($conn);

                    mysqli_stmt_close($stmt);

                    // Record activity
                    try {

                        logActivity(
                            $conn,
                            $admin_id,
                            "user_created",
                            "Admin created a new user account (User ID: " .
                            $new_user_id . ")."
                        );

                    } catch (Throwable $e) {

                        error_log(
                            "User creation activity logging failed: " .
                            $e->getMessage()
                        );
                    }

                    $success = "User created successfully!";

                    // Clear form fields
                    $name = "";
                    $email = "";
                    $password = "";
                    $role = "user";

                    // Rotate CSRF token
                    $_SESSION["csrf_token"] = bin2hex(
                        random_bytes(32)
                    );

                    $csrf_token = $_SESSION["csrf_token"];

                } catch (mysqli_sql_exception $e) {

                    error_log(
                        "User creation failed: " . $e->getMessage()
                    );

                    if ((int) $e->getCode() === 1062) {

                        $error = "This email is already registered.";

                    } else {

                        $error = "Unable to create user. Please try again.";
                    }
                }
            }
        }
    }
}

// Page title
$page_title = "Add New User";

// Load shared header
require_once __DIR__ . "/../includes/header.php";

?>

<!-- Page Heading -->
<section class="page-heading">

    <div>

        <span class="welcome-label">
            USER MANAGEMENT
        </span>

        <h2>Create New User</h2>

        <p>
            Add a new account and assign its access permissions.
        </p>

    </div>

    <a href="users.php" class="btn btn-secondary">
        Back to User Management
    </a>

</section>


<!-- Error Message -->
<?php if ($error !== ""): ?>

    <div class="alert alert-error" role="alert">

        <?= htmlspecialchars(
            $error,
            ENT_QUOTES,
            "UTF-8"
        ) ?>

    </div>

<?php endif; ?>


<!-- Success Message -->
<?php if ($success !== ""): ?>

    <div class="alert alert-success" role="status">

        <?= htmlspecialchars(
            $success,
            ENT_QUOTES,
            "UTF-8"
        ) ?>

        <a href="users.php" class="success-action-link">
            View all users
        </a>

    </div>

<?php endif; ?>


<!-- Add User Layout -->
<div class="add-user-layout">

    <section class="dashboard-card add-user-card">

        <div class="dashboard-section-header">

            <div>

                <h2>User Information</h2>

                <p>
                    Enter the account details below.
                </p>

            </div>

            <div class="add-user-icon">
                <span aria-hidden="true">+</span>
            </div>

        </div>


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


            <!-- Name -->
            <div class="form-group">

                <label for="name">
                    Full Name
                </label>

                <input
                    type="text"
                    id="name"
                    name="name"
                    value="<?= htmlspecialchars(
                        $name,
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    maxlength="100"
                    placeholder="Enter full name"
                    autocomplete="name"
                    required
                >

            </div>


            <!-- Email -->
            <div class="form-group">

                <label for="email">
                    Email Address
                </label>

                <input
                    type="email"
                    id="email"
                    name="email"
                    value="<?= htmlspecialchars(
                        $email,
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    maxlength="150"
                    placeholder="Enter email address"
                    autocomplete="email"
                    required
                >

            </div>


            <!-- Password -->
            <div class="form-group">

                <label for="password">
                    Password
                </label>

                <div class="password-input-wrapper">

                    <input
                        type="password"
                        id="password"
                        name="password"
                        minlength="8"
                        placeholder="Create a password"
                        autocomplete="new-password"
                        required
                    >

                    <button
                        type="button"
                        class="password-toggle"
                        id="togglePassword"
                        aria-label="Show password"
                    >
                        Show
                    </button>

                </div>

                <small>
                    Use at least 8 characters for the password.
                </small>

            </div>


            <!-- Role -->
            <div class="form-group">

                <label for="role">
                    Account Role
                </label>

                <select
                    id="role"
                    name="role"
                    required
                >

                    <option
                        value="user"
                        <?= $role === "user" ? "selected" : "" ?>
                    >
                        Regular User
                    </option>

                    <option
                        value="admin"
                        <?= $role === "admin" ? "selected" : "" ?>
                    >
                        Administrator
                    </option>

                </select>

                <small>
                    Choose the permissions this account should have.
                </small>

            </div>


            <!-- Form Actions -->
            <div class="add-user-actions">

                <button
                    type="submit"
                    class="btn btn-primary"
                >
                    Create User
                </button>

                <a
                    href="users.php"
                    class="btn btn-secondary"
                >
                    Cancel
                </a>

            </div>

        </form>

    </section>


    <!-- Information Panel -->
    <aside class="dashboard-card add-user-info">

        <div class="add-user-info-icon">
            <span aria-hidden="true">i</span>
        </div>

        <h3>Account Permissions</h3>

        <p>
            The selected role determines which parts of the system
            the new account can access.
        </p>

        <div class="permission-item">

            <span class="permission-dot permission-admin"></span>

            <div>

                <strong>Administrator</strong>

                <p>
                    Can manage users, view activity logs, and access
                    administrative features.
                </p>

            </div>

        </div>

        <div class="permission-item">

            <span class="permission-dot permission-user"></span>

            <div>

                <strong>Regular User</strong>

                <p>
                    Can access the standard dashboard and personal
                    account features.
                </p>

            </div>

        </div>

        <div class="security-note">

            <strong>Security note</strong>

            <p>
                Passwords are securely hashed before being stored
                in the database.
            </p>

        </div>

    </aside>

</div>


<script>
document.addEventListener("DOMContentLoaded", function () {

    const passwordInput = document.getElementById("password");
    const toggleButton = document.getElementById("togglePassword");

    if (!passwordInput || !toggleButton) {
        return;
    }

    toggleButton.addEventListener("click", function () {

        const isPassword = passwordInput.type === "password";

        passwordInput.type = isPassword ? "text" : "password";

        toggleButton.textContent = isPassword ? "Hide" : "Show";

        toggleButton.setAttribute(
            "aria-label",
            isPassword ? "Hide password" : "Show password"
        );

    });

});
</script>


<?php

// Load shared footer
require_once __DIR__ . "/../includes/footer.php";

?>
