
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";

// Check login
if (!isset($_SESSION["user_id"])) {
    header("Location: ../auth/login.php");
    exit;
}

// Get current user ID
$user_id = (int) $_SESSION["user_id"];

// Fetch latest account information
$sql = "
    SELECT id, name, email, role, created_at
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

// Check whether account exists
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

$user_role = htmlspecialchars(
    ucfirst($user["role"]),
    ENT_QUOTES,
    "UTF-8"
);

$user_initial = strtoupper(
    substr($user["name"], 0, 1)
);

$user_initial = htmlspecialchars(
    $user_initial,
    ENT_QUOTES,
    "UTF-8"
);

$created_at = htmlspecialchars(
    date("F j, Y", strtotime($user["created_at"])),
    ENT_QUOTES,
    "UTF-8"
);

$role_class = $user["role"] === "admin"
    ? "profile-role-admin"
    : "profile-role-user";

// Page title
$page_title = "My Profile";

// Load shared header
require_once __DIR__ . "/../includes/header.php";

?>

<div class="page-heading">

    <div>

        <span class="profile-eyebrow">
            ACCOUNT SETTINGS
        </span>

        <h2>My Profile</h2>

        <p>
            Manage your personal information and account security.
        </p>

    </div>

    <a href="index.php" class="btn btn-secondary">
        Back to Dashboard
    </a>

</div>


<div class="profile-layout">

    <!-- Profile Overview -->

    <div class="card profile-overview">

        <div class="profile-avatar">
            <?= $user_initial ?>
        </div>

        <h3 class="profile-name">
            <?= $user_name ?>
        </h3>

        <p class="profile-email">
            <?= $user_email ?>
        </p>

        <span class="profile-role <?= $role_class ?>">
            <?= $user_role ?>
        </span>

        <div class="profile-divider"></div>

        <div class="profile-overview-details">

            <div class="profile-detail">

                <span>Account ID</span>

                <strong>
                    #<?= (int) $user["id"] ?>
                </strong>

            </div>

            <div class="profile-detail">

                <span>Member Since</span>

                <strong>
                    <?= $created_at ?>
                </strong>

            </div>

            <div class="profile-detail">

                <span>Account Status</span>

                <strong class="profile-status">
                    <span class="profile-status-dot"></span>
                    Active
                </strong>

            </div>

        </div>

        <a
            href="edit-profile.php"
            class="btn btn-primary profile-edit-button"
        >
            Edit Profile
        </a>

    </div>


    <!-- Personal Information -->

    <div class="profile-content">

        <div class="card profile-information">

            <div class="profile-section-heading">

                <div>

                    <h3>Personal Information</h3>

                    <p>
                        Your registered account details.
                    </p>

                </div>

                <span class="profile-section-icon">
                    <i class="profile-icon-user"></i>
                </span>

            </div>

            <div class="profile-information-list">

                <div class="profile-information-item">

                    <div class="profile-information-label">
                        Full Name
                    </div>

                    <div class="profile-information-value">
                        <?= $user_name ?>
                    </div>

                </div>

                <div class="profile-information-item">

                    <div class="profile-information-label">
                        Email Address
                    </div>

                    <div class="profile-information-value">
                        <?= $user_email ?>
                    </div>

                </div>

                <div class="profile-information-item">

                    <div class="profile-information-label">
                        Account Role
                    </div>

                    <div class="profile-information-value">
                        <?= $user_role ?>
                    </div>

                </div>

                <div class="profile-information-item">

                    <div class="profile-information-label">
                        Registration Date
                    </div>

                    <div class="profile-information-value">
                        <?= $created_at ?>
                    </div>

                </div>

            </div>

            <div class="profile-actions">

                <a
                    href="edit-profile.php"
                    class="btn btn-primary"
                >
                    Edit Information
                </a>

            </div>

        </div>


        <!-- Account Security -->

        <div class="card profile-security">

            <div class="profile-section-heading">

                <div>

                    <h3>Account Security</h3>

                    <p>
                        Keep your account protected.
                    </p>

                </div>

                <span class="profile-security-icon">
                    <i class="profile-icon-lock"></i>
                </span>

            </div>

            <div class="profile-security-content">

                <div class="profile-security-symbol">
                    <span>&#128274;</span>
                </div>

                <div>

                    <strong>Password Protection</strong>

                    <p>
                        Regularly update your password and never share
                        your login credentials with anyone.
                    </p>

                </div>

            </div>

            <div class="profile-actions">

                <a
                    href="change-password.php"
                    class="btn btn-secondary"
                >
                    Change Password
                </a>

            </div>

        </div>

    </div>

</div>


<?php

require_once __DIR__ . "/../includes/footer.php";

?>
