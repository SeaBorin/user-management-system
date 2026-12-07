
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

// Generate CSRF token
$csrf_token = generateCsrfToken();

$errors = [];
$success = "";

// Fetch current user
$sql = "
    SELECT id, name, email, role
    FROM users
    WHERE id = ?
";

$stmt = mysqli_prepare($conn, $sql);

mysqli_stmt_bind_param(
    $stmt,
    "i",
    $user_id
);

mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);

$user = mysqli_fetch_assoc($result);

mysqli_stmt_close($stmt);

// Check account exists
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

// Refresh session
$_SESSION["user_name"] = $user["name"];
$_SESSION["user_role"] = $user["role"];

// Handle submission
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF
    $submitted_token = $_POST["csrf_token"] ?? null;

    if (
        !is_string($submitted_token) ||
        !verifyCsrfToken($submitted_token)
    ) {

        $errors[] = "Invalid request. Please refresh the page and try again.";
    }

    // Validate input types
    if (empty($errors)) {

        $name_input = $_POST["name"] ?? "";
        $email_input = $_POST["email"] ?? "";

        if (
            !is_string($name_input) ||
            !is_string($email_input)
        ) {

            $errors[] = "Invalid form information.";

        } else {

            $name = trim($name_input);
            $email = trim($email_input);

            $user["name"] = $name;
            $user["email"] = $email;
        }
    }

    // Validate fields
    if (empty($errors)) {

        if ($name === "") {

            $errors[] = "Name is required.";

        } elseif (strlen($name) > 100) {

            $errors[] = "Name cannot exceed 100 characters.";
        }

        if ($email === "") {

            $errors[] = "Email is required.";

        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {

            $errors[] = "Please enter a valid email address.";

        } elseif (strlen($email) > 150) {

            $errors[] = "Email cannot exceed 150 characters.";
        }
    }

    // Check duplicate email
    if (empty($errors)) {

        $check_sql = "
            SELECT id
            FROM users
            WHERE email = ? AND id != ?
        ";

        $check_stmt = mysqli_prepare(
            $conn,
            $check_sql
        );

        mysqli_stmt_bind_param(
            $check_stmt,
            "si",
            $email,
            $user_id
        );

        mysqli_stmt_execute($check_stmt);

        $check_result = mysqli_stmt_get_result(
            $check_stmt
        );

        if (mysqli_num_rows($check_result) > 0) {
            $errors[] = "This email address is already being used.";
        }

        mysqli_stmt_close($check_stmt);
    }

    // Update profile
    if (empty($errors)) {

        $update_sql = "
            UPDATE users
            SET name = ?, email = ?
            WHERE id = ?
        ";

        $update_stmt = null;

        try {

            $update_stmt = mysqli_prepare(
                $conn,
                $update_sql
            );

            mysqli_stmt_bind_param(
                $update_stmt,
                "ssi",
                $name,
                $email,
                $user_id
            );

            mysqli_stmt_execute($update_stmt);

            mysqli_stmt_close($update_stmt);
            $update_stmt = null;

            // Refresh session name
            $_SESSION["user_name"] = $name;

            // Refresh displayed information
            $user["name"] = $name;
            $user["email"] = $email;

            // Log profile update
            try {

                logActivity(
                    $conn,
                    $user_id,
                    "profile_update",
                    "User updated their profile information."
                );

            } catch (Throwable $e) {

                error_log(
                    "Profile activity logging failed: " .
                    $e->getMessage()
                );
            }

            // Rotate CSRF token
            $_SESSION["csrf_token"] = bin2hex(
                random_bytes(32)
            );

            $csrf_token = $_SESSION["csrf_token"];

            $success = "Your profile has been updated successfully.";

        } catch (mysqli_sql_exception $e) {

            if ($update_stmt instanceof mysqli_stmt) {
                mysqli_stmt_close($update_stmt);
            }

            // Handle duplicate email race condition
            if ((int) $e->getCode() === 1062) {

                $errors[] = "This email address is already being used.";

            } else {

                error_log(
                    "Profile update failed: " .
                    $e->getMessage()
                );

                $errors[] = "Unable to update your profile. Please try again.";
            }
        }
    }
}

// Prepare display values
$user_name = htmlspecialchars(
    $user["name"],
    ENT_QUOTES,
    "UTF-8"
);

$user_email = htmlspecialchars(
    $user["email"],
    ENT_QUOTES,
    "UTF-8"
);

$user_initial = htmlspecialchars(
    strtoupper(substr($user["name"], 0, 1)),
    ENT_QUOTES,
    "UTF-8"
);

// Page title
$page_title = "Edit My Profile";

// Shared header
require_once __DIR__ . "/../includes/header.php";

?>

<div class="page-heading">

    <div>

        <span class="profile-eyebrow">
            ACCOUNT SETTINGS
        </span>

        <h2>Edit My Profile</h2>

        <p>
            Update your personal information and account details.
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


<div class="edit-profile-layout">

    <!-- Edit Profile Form -->

    <div class="card edit-profile-form-card">

        <div class="profile-section-heading">

            <div>

                <h3>Personal Information</h3>

                <p>
                    Update your name and email address.
                </p>

            </div>

            <span class="profile-section-icon">
                <i class="profile-icon-user"></i>
            </span>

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

            <div class="form-group">

                <label for="name">Full Name</label>

                <input
                    type="text"
                    id="name"
                    name="name"
                    value="<?= $user_name ?>"
                    maxlength="100"
                    placeholder="Enter your full name"
                    autocomplete="name"
                    required
                >

                <small class="form-help">
                    Your name will appear throughout the system.
                </small>

            </div>

            <div class="form-group">

                <label for="email">Email Address</label>

                <input
                    type="email"
                    id="email"
                    name="email"
                    value="<?= $user_email ?>"
                    maxlength="150"
                    placeholder="Enter your email address"
                    autocomplete="email"
                    required
                >

                <small class="form-help">
                    Use an email address that belongs to you.
                </small>

            </div>

            <div class="edit-profile-actions">

                <button type="submit" class="btn btn-primary">
                    Save Changes
                </button>

                <a href="profile.php" class="btn btn-secondary">
                    Cancel
                </a>

            </div>

        </form>

    </div>


    <!-- Profile Preview -->

    <div class="card edit-profile-preview">

        <h3>Profile Preview</h3>

        <p class="edit-profile-preview-description">
            Your account information.
        </p>

        <div class="profile-avatar edit-profile-avatar">
            <?= $user_initial ?>
        </div>

        <h3 class="edit-profile-preview-name">
            <?= $user_name ?>
        </h3>

        <p class="edit-profile-preview-email">
            <?= $user_email ?>
        </p>

        <div class="profile-divider"></div>

        <div class="edit-profile-tip">

            <span class="edit-profile-tip-icon">
                &#128161;
            </span>

            <div>

                <strong>Keep your details updated</strong>

                <p>
                    Make sure your name and email address are accurate
                    so your account information stays current.
                </p>

            </div>

        </div>

        <div class="edit-profile-tip">

            <span class="edit-profile-tip-icon">
                &#128274;
            </span>

            <div>

                <strong>Password security</strong>

                <p>
                    Changing your profile information does not change
                    your password.
                </p>

                <a href="change-password.php">
                    Change your password
                </a>

            </div>

        </div>

    </div>

</div>


<?php

require_once __DIR__ . "/../includes/footer.php";

?>
