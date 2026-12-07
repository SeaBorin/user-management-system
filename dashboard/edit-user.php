
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/activity-log.php";
require_once __DIR__ . "/../includes/csrf.php";

// ==========================================
// 1. Check Login
// ==========================================

if (!isset($_SESSION["user_id"])) {
    header("Location: ../auth/login.php");
    exit;
}

$admin_id = (int) $_SESSION["user_id"];

// ==========================================
// 2. Verify Current Administrator
// ==========================================

$admin_sql = "
    SELECT name, role
    FROM users
    WHERE id = ?
";

$admin_stmt = mysqli_prepare($conn, $admin_sql);

mysqli_stmt_bind_param($admin_stmt, "i", $admin_id);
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

// ==========================================
// 3. Generate CSRF Token
// ==========================================

$csrf_token = generateCsrfToken();

// ==========================================
// 4. Validate User ID
// ==========================================

$id = filter_input(INPUT_GET, "id", FILTER_VALIDATE_INT);

if (!$id || $id < 1) {
    http_response_code(400);
    exit("Invalid user ID.");
}

// ==========================================
// 5. Fetch Existing User
// ==========================================

$sql = "
    SELECT id, name, email, role
    FROM users
    WHERE id = ?
";

$stmt = mysqli_prepare($conn, $sql);

mysqli_stmt_bind_param($stmt, "i", $id);
mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);
$user = mysqli_fetch_assoc($result);

mysqli_stmt_close($stmt);

if (!$user) {
    http_response_code(404);
    exit("User not found.");
}

// ==========================================
// 6. Initialize Messages
// ==========================================

$error = "";
$success = "";

// Check whether editing own account
$is_own_account = ($id === $admin_id);

// ==========================================
// 7. Handle Form Submission
// ==========================================

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // --------------------------------------
    // Verify CSRF Token
    // --------------------------------------

    $submitted_token = $_POST["csrf_token"] ?? null;

    if (
        !is_string($submitted_token) ||
        !verifyCsrfToken($submitted_token)
    ) {

        http_response_code(403);

        $error = "Invalid request. Please refresh the page and try again.";

    }

    // --------------------------------------
    // Validate Input Types
    // --------------------------------------

    if ($error === "") {

        $name_input = $_POST["name"] ?? "";
        $email_input = $_POST["email"] ?? "";
        $role_input = $_POST["role"] ?? "";

        if (
            !is_string($name_input) ||
            !is_string($email_input) ||
            !is_string($role_input)
        ) {

            $error = "Invalid form information.";

        } else {

            $name = trim($name_input);
            $email = trim($email_input);
            $role = $role_input;

            // Preserve submitted values
            $user["name"] = $name;
            $user["email"] = $email;

            if (!$is_own_account) {
                $user["role"] = $role;
            }

        }

    }

    // --------------------------------------
    // Validate Values
    // --------------------------------------

    if ($error === "") {

        if ($name === "") {

            $error = "Name is required.";

        } elseif (strlen($name) > 100) {

            $error = "Name cannot exceed 100 characters.";

        } elseif ($email === "") {

            $error = "Email is required.";

        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {

            $error = "Invalid email address.";

        } elseif (strlen($email) > 150) {

            $error = "Email cannot exceed 150 characters.";

        } elseif (
            !in_array($role, ["admin", "user"], true)
        ) {

            $error = "Invalid role.";

        } elseif (
            $is_own_account &&
            $role !== "admin"
        ) {

            $error = "You cannot remove your own administrator role.";

        }

    }

    // --------------------------------------
    // Check Duplicate Email
    // --------------------------------------

    if ($error === "") {

        $check_sql = "
            SELECT id
            FROM users
            WHERE email = ? AND id != ?
        ";

        $check_stmt = mysqli_prepare($conn, $check_sql);

        mysqli_stmt_bind_param(
            $check_stmt,
            "si",
            $email,
            $id
        );

        mysqli_stmt_execute($check_stmt);

        $check_result = mysqli_stmt_get_result($check_stmt);

        $email_exists = mysqli_num_rows($check_result) > 0;

        mysqli_stmt_close($check_stmt);

        if ($email_exists) {

            $error = "This email is already used by another account.";

        }

    }

    // ======================================
    // 8. Update User Securely
    // ======================================

    if ($error === "") {

        $transaction_started = false;

        try {

            // Start transaction
            mysqli_begin_transaction($conn);

            $transaction_started = true;

            // Lock user records while checking
            // administrator count
            $lock_sql = "
                SELECT id, role
                FROM users
                ORDER BY id
                FOR UPDATE
            ";

            $lock_stmt = mysqli_prepare($conn, $lock_sql);

            mysqli_stmt_execute($lock_stmt);

            $lock_result = mysqli_stmt_get_result($lock_stmt);

            $admin_count = 0;
            $target_is_admin = false;
            $target_exists = false;

            while ($row = mysqli_fetch_assoc($lock_result)) {

                if ($row["role"] === "admin") {
                    $admin_count++;
                }

                if ((int) $row["id"] === $id) {

                    $target_exists = true;

                    $target_is_admin = (
                        $row["role"] === "admin"
                    );

                }

            }

            mysqli_stmt_close($lock_stmt);

            // ----------------------------------
            // Check Target Still Exists
            // ----------------------------------

            if (!$target_exists) {

                mysqli_rollback($conn);

                $transaction_started = false;

                $error = "This user no longer exists. Please refresh the page.";

            }

            // ----------------------------------
            // Prevent Last Admin Demotion
            // ----------------------------------

            elseif (
                $target_is_admin &&
                $role !== "admin" &&
                $admin_count <= 1
            ) {

                mysqli_rollback($conn);

                $transaction_started = false;

                $error = "You cannot demote the last administrator.";

            }

            // ----------------------------------
            // Update User
            // ----------------------------------

            else {

                $update_sql = "
                    UPDATE users
                    SET name = ?, email = ?, role = ?
                    WHERE id = ?
                ";

                $update_stmt = mysqli_prepare(
                    $conn,
                    $update_sql
                );

                mysqli_stmt_bind_param(
                    $update_stmt,
                    "sssi",
                    $name,
                    $email,
                    $role,
                    $id
                );

                mysqli_stmt_execute($update_stmt);

                mysqli_stmt_close($update_stmt);

                // Commit transaction
                mysqli_commit($conn);

                $transaction_started = false;

                $success = "User updated successfully!";

                // ----------------------------------
                // Update Own Session
                // ----------------------------------

                if ($is_own_account) {

                    $_SESSION["user_name"] = $name;
                    $_SESSION["user_role"] = $role;

                }

                // ----------------------------------
                // Record Activity
                // ----------------------------------

                try {

                    logActivity(
                        $conn,
                        $admin_id,
                        "user_updated",
                        "Admin updated user account (User ID: " . $id . ")."
                    );

                } catch (Throwable $e) {

                    error_log(
                        "User update activity logging failed: " .
                        $e->getMessage()
                    );

                }

                // ----------------------------------
                // Rotate CSRF Token
                // ----------------------------------

                $_SESSION["csrf_token"] = bin2hex(
                    random_bytes(32)
                );

                $csrf_token = $_SESSION["csrf_token"];

                // ----------------------------------
                // Refresh Displayed Information
                // ----------------------------------

                $user["name"] = $name;
                $user["email"] = $email;
                $user["role"] = $role;

            }

        } catch (Throwable $e) {

            // Roll back failed transaction
            if ($transaction_started) {

                try {

                    mysqli_rollback($conn);

                } catch (Throwable $rollback_error) {

                    error_log(
                        "Transaction rollback failed: " .
                        $rollback_error->getMessage()
                    );

                }

            }

            error_log(
                "User update failed: " .
                $e->getMessage()
            );

            if (
                $e instanceof mysqli_sql_exception &&
                (int) $e->getCode() === 1062
            ) {

                $error = "This email is already used by another account.";

            } else {

                $error = "Unable to update user. Please try again.";

            }

        }

    }

}

// ==========================================
// 9. Page Title
// ==========================================

$page_title = "Edit User";

require_once __DIR__ . "/../includes/header.php";

?>

<!-- ======================================
     10. Page Heading
======================================= -->

<section class="page-heading">

    <div>

        <span class="welcome-label">
            USER MANAGEMENT
        </span>

        <h2>Edit User Account</h2>

        <p>
            Update account details and access permissions.
        </p>

    </div>

    <a href="users.php" class="btn btn-secondary">
        &larr; Back to User Management
    </a>

</section>

<!-- ======================================
     11. Error Message
======================================= -->

<?php if ($error !== ""): ?>

    <div class="alert alert-error" role="alert">

        <?= htmlspecialchars(
            $error,
            ENT_QUOTES,
            "UTF-8"
        ) ?>

    </div>

<?php endif; ?>

<!-- ======================================
     12. Success Message
======================================= -->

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

<!-- ======================================
     13. Main Edit User Layout
======================================= -->

<div class="edit-user-layout">

    <!-- Edit Form -->

    <section class="dashboard-card edit-user-card">

        <div class="dashboard-section-header">

            <div>

                <h2>Edit User Information</h2>

                <p>
                    Update the account information below.
                </p>

            </div>

            <div class="edit-user-icon" aria-hidden="true">
                &#9998;
            </div>

        </div>

        <form method="POST" action="">

            <!-- CSRF Token -->

            <input
                type="hidden"
                name="csrf_token"
                value="<?= htmlspecialchars(
                    $csrf_token,
                    ENT_QUOTES,
                    "UTF-8"
                ) ?>"
            >

            <!-- Full Name -->

            <div class="form-group">

                <label for="name">
                    Full Name
                </label>

                <input
                    type="text"
                    id="name"
                    name="name"
                    value="<?= htmlspecialchars(
                        $user["name"],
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
                        $user["email"],
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    maxlength="150"
                    placeholder="Enter email address"
                    autocomplete="email"
                    required
                >

            </div>

            <!-- Account Role -->

            <div class="form-group">

                <label for="role">
                    Account Role
                </label>

                <select
                    id="role"
                    name="<?= $is_own_account ? "" : "role" ?>"
                    required
                    <?= $is_own_account ? "disabled" : "" ?>
                >

                    <option
                        value="user"
                        <?= $user["role"] === "user" ? "selected" : "" ?>
                    >
                        Regular User
                    </option>

                    <option
                        value="admin"
                        <?= $user["role"] === "admin" ? "selected" : "" ?>
                    >
                        Administrator
                    </option>

                </select>

                <?php if ($is_own_account): ?>

                    <input
                        type="hidden"
                        name="role"
                        value="admin"
                    >

                    <small>
                        Your administrator role cannot be changed here.
                    </small>

                <?php else: ?>

                    <small>
                        Administrators can manage users and view activity logs.
                    </small>

                <?php endif; ?>

            </div>

            <!-- Form Actions -->

            <div class="edit-user-actions">

                <button
                    type="submit"
                    class="btn btn-primary"
                >
                    Save Changes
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

    <!-- ==================================
         User Summary
    =================================== -->

    <aside class="dashboard-card edit-user-summary">

        <div class="edit-user-avatar">

            <?= htmlspecialchars(
                strtoupper(substr($user["name"], 0, 1)),
                ENT_QUOTES,
                "UTF-8"
            ) ?>

        </div>

        <h3>

            <?= htmlspecialchars(
                $user["name"],
                ENT_QUOTES,
                "UTF-8"
            ) ?>

        </h3>

        <p class="edit-user-email">

            <?= htmlspecialchars(
                $user["email"],
                ENT_QUOTES,
                "UTF-8"
            ) ?>

        </p>

        <span class="badge <?= $user["role"] === "admin"
            ? "badge-admin"
            : "badge-user"
        ?>">

            <?= htmlspecialchars(
                ucfirst($user["role"]),
                ENT_QUOTES,
                "UTF-8"
            ) ?>

        </span>

        <?php if ($is_own_account): ?>

            <p class="edit-own-account-note">
                This is your own administrator account.
            </p>

        <?php endif; ?>

        <div class="edit-summary-divider"></div>

        <h4>
            Role Permissions
        </h4>

        <div class="summary-permission">

            <span class="permission-dot permission-admin"></span>

            <div>

                <strong>
                    Administrator
                </strong>

                <p>
                    User management and administrative activity logs.
                </p>

            </div>

        </div>

        <div class="summary-permission">

            <span class="permission-dot permission-user"></span>

            <div>

                <strong>
                    Regular User
                </strong>

                <p>
                    Standard dashboard and personal account features.
                </p>

            </div>

        </div>

    </aside>

</div>

<?php require_once __DIR__ . "/../includes/footer.php"; ?>
