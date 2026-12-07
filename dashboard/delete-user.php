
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

// Only accept POST requests
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    http_response_code(405);
    exit("Method not allowed.");
}

// Verify CSRF token
$token = $_POST["csrf_token"] ?? null;

if (
    !is_string($token) ||
    !verifyCsrfToken($token)
) {
    http_response_code(403);
    exit("Invalid security token. Please try again.");
}

// Validate target user ID
$id_input = $_POST["id"] ?? null;

if (
    !is_string($id_input) &&
    !is_int($id_input)
) {
    http_response_code(400);
    exit("Invalid user ID.");
}

$id = filter_var(
    $id_input,
    FILTER_VALIDATE_INT
);

if ($id === false || $id < 1) {
    http_response_code(400);
    exit("Invalid user ID.");
}

// Prevent self-deletion
if ($id === $admin_id) {
    http_response_code(403);
    exit("You cannot delete your own account.");
}

$transaction_started = false;

try {

    // Start transaction
    mysqli_begin_transaction($conn);

    $transaction_started = true;

    // Lock and verify current administrator
    $current_admin_sql = "
        SELECT id, name, role
        FROM users
        WHERE id = ?
        FOR UPDATE
    ";

    $current_admin_stmt = mysqli_prepare(
        $conn,
        $current_admin_sql
    );

    mysqli_stmt_bind_param(
        $current_admin_stmt,
        "i",
        $admin_id
    );

    mysqli_stmt_execute($current_admin_stmt);

    $current_admin_result = mysqli_stmt_get_result(
        $current_admin_stmt
    );

    $current_admin = mysqli_fetch_assoc(
        $current_admin_result
    );

    mysqli_stmt_close($current_admin_stmt);

    // Verify administrator permissions
    if (
        !$current_admin ||
        $current_admin["role"] !== "admin"
    ) {

        mysqli_rollback($conn);

        $transaction_started = false;

        http_response_code(403);
        exit("Access denied. Admins only.");
    }

    // Refresh session information
    $_SESSION["user_name"] = $current_admin["name"];
    $_SESSION["user_role"] = $current_admin["role"];

    // Lock administrator records
    $admin_sql = "
        SELECT id
        FROM users
        WHERE role = 'admin'
        FOR UPDATE
    ";

    $admin_stmt = mysqli_prepare(
        $conn,
        $admin_sql
    );

    mysqli_stmt_execute($admin_stmt);

    $admin_result = mysqli_stmt_get_result(
        $admin_stmt
    );

    $total_admins = mysqli_num_rows(
        $admin_result
    );

    mysqli_stmt_close($admin_stmt);

    // Lock target user
    $user_sql = "
        SELECT id, name, email, role
        FROM users
        WHERE id = ?
        FOR UPDATE
    ";

    $user_stmt = mysqli_prepare(
        $conn,
        $user_sql
    );

    mysqli_stmt_bind_param(
        $user_stmt,
        "i",
        $id
    );

    mysqli_stmt_execute($user_stmt);

    $user_result = mysqli_stmt_get_result(
        $user_stmt
    );

    $user = mysqli_fetch_assoc(
        $user_result
    );

    mysqli_stmt_close($user_stmt);

    // Check target account
    if (!$user) {

        mysqli_rollback($conn);

        $transaction_started = false;

        http_response_code(404);
        exit("User not found.");
    }

    // Prevent deleting the last administrator
    if (
        $user["role"] === "admin" &&
        $total_admins <= 1
    ) {

        mysqli_rollback($conn);

        $transaction_started = false;

        http_response_code(403);
        exit("You cannot delete the last administrator.");
    }

    // Delete target user
    $delete_sql = "
        DELETE FROM users
        WHERE id = ?
    ";

    $delete_stmt = mysqli_prepare(
        $conn,
        $delete_sql
    );

    mysqli_stmt_bind_param(
        $delete_stmt,
        "i",
        $id
    );

    mysqli_stmt_execute($delete_stmt);

    $deleted = mysqli_stmt_affected_rows(
        $delete_stmt
    ) === 1;

    mysqli_stmt_close($delete_stmt);

    if (!$deleted) {

        throw new RuntimeException(
            "User deletion did not affect any records."
        );
    }

    // Commit transaction
    mysqli_commit($conn);

    $transaction_started = false;

} catch (Throwable $e) {

    // Roll back if necessary
    if ($transaction_started) {

        try {

            mysqli_rollback($conn);

        } catch (Throwable $rollback_error) {

            error_log(
                "Database rollback failed: " .
                $rollback_error->getMessage()
            );
        }
    }

    error_log(
        "User deletion failed: " .
        $e->getMessage()
    );

    http_response_code(500);

    exit("Unable to delete user. Please try again.");
}


// Record deletion activity
try {

    logActivity(
        $conn,
        $admin_id,
        "user_deleted",
        "Admin deleted user account (User ID: " .
        $id . ", Name: " . $user["name"] .
        ", Email: " . $user["email"] . ")."
    );

} catch (Throwable $e) {

    error_log(
        "User deletion activity logging failed: " .
        $e->getMessage()
    );
}


// Rotate CSRF token
$_SESSION["csrf_token"] = bin2hex(
    random_bytes(32)
);

// Redirect
header("Location: users.php?deleted=1");
exit;

?>
