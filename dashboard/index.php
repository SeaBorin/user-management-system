
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/csrf.php";

// Check login
if (!isset($_SESSION["user_id"])) {
    header("Location: ../auth/login.php");
    exit;
}

// Get logged-in user ID
$user_id = (int) $_SESSION["user_id"];

// Fetch current user information
$user_sql = "
    SELECT id, name, email, role, created_at
    FROM users
    WHERE id = ?
";

$user_stmt = mysqli_prepare($conn, $user_sql);

mysqli_stmt_bind_param($user_stmt, "i", $user_id);
mysqli_stmt_execute($user_stmt);

$user_result = mysqli_stmt_get_result($user_stmt);
$current_user = mysqli_fetch_assoc($user_result);

mysqli_stmt_close($user_stmt);

// If account no longer exists, destroy session
if (!$current_user) {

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
                "samesite" => $params["samesite"]
            ]
        );
    }

    session_destroy();

    header("Location: ../auth/login.php");
    exit;
}

// Refresh session information from database
$user_name = $current_user["name"];
$user_role = $current_user["role"];

$_SESSION["user_name"] = $user_name;
$_SESSION["user_role"] = $user_role;

// Initialize statistics
$total_users = 0;
$total_admins = 0;
$total_regular_users = 0;
$registered_today = 0;
$registered_this_month = 0;

// Initialize query results
$recent_users_result = null;
$recent_users_stmt = null;

$activity_result = null;
$activity_stmt = null;

// Admin dashboard
if ($user_role === "admin") {

    // Get dashboard statistics
    $stats_sql = "
        SELECT
            COUNT(*) AS total_users,

            SUM(
                CASE WHEN role = 'admin'
                THEN 1 ELSE 0 END
            ) AS total_admins,

            SUM(
                CASE WHEN role = 'user'
                THEN 1 ELSE 0 END
            ) AS total_regular_users,

            SUM(
                CASE WHEN DATE(created_at) = CURDATE()
                THEN 1 ELSE 0 END
            ) AS registered_today,

            SUM(
                CASE
                    WHEN YEAR(created_at) = YEAR(CURDATE())
                    AND MONTH(created_at) = MONTH(CURDATE())
                    THEN 1 ELSE 0
                END
            ) AS registered_this_month

        FROM users
    ";

    $stats_result = mysqli_query($conn, $stats_sql);
    $stats = mysqli_fetch_assoc($stats_result);

    mysqli_free_result($stats_result);

    $total_users = (int) $stats["total_users"];
    $total_admins = (int) $stats["total_admins"];
    $total_regular_users = (int) $stats["total_regular_users"];
    $registered_today = (int) $stats["registered_today"];
    $registered_this_month = (int) $stats["registered_this_month"];

    // Get five newest users
    $recent_users_sql = "
        SELECT id, name, email, role, created_at
        FROM users
        ORDER BY created_at DESC, id DESC
        LIMIT 5
    ";

    $recent_users_stmt = mysqli_prepare($conn, $recent_users_sql);

    mysqli_stmt_execute($recent_users_stmt);

    $recent_users_result = mysqli_stmt_get_result($recent_users_stmt);
}

// Get recent activity
if ($user_role === "admin") {

    // Admin sees all activity
    $activity_sql = "
        SELECT
            activity_logs.action,
            activity_logs.description,
            activity_logs.created_at,
            users.name
        FROM activity_logs
        LEFT JOIN users
            ON activity_logs.user_id = users.id
        ORDER BY activity_logs.created_at DESC,
                 activity_logs.id DESC
        LIMIT 5
    ";

    $activity_stmt = mysqli_prepare($conn, $activity_sql);

} else {

    // Regular users see only their own activity
    $activity_sql = "
        SELECT action, description, created_at
        FROM activity_logs
        WHERE user_id = ?
        ORDER BY created_at DESC, id DESC
        LIMIT 5
    ";

    $activity_stmt = mysqli_prepare($conn, $activity_sql);

    mysqli_stmt_bind_param(
        $activity_stmt,
        "i",
        $user_id
    );
}

mysqli_stmt_execute($activity_stmt);

$activity_result = mysqli_stmt_get_result($activity_stmt);

// Page title
$page_title = "Dashboard";

// Load shared header
require_once __DIR__ . "/../includes/header.php";

?>

<!-- Welcome Section -->
<section class="dashboard-welcome">

    <div>

        <span class="welcome-label">
            OVERVIEW
        </span>

        <h2>
            Welcome back,
            <?= htmlspecialchars(
                $user_name,
                ENT_QUOTES,
                "UTF-8"
            ) ?>!
        </h2>

        <p>
            Here's what's happening with your
            <?= $user_role === "admin"
                ? "management system"
                : "account"
            ?> today.
        </p>

    </div>

    <div class="welcome-date">

        <span>Today</span>

        <strong>
            <?= date("F j, Y") ?>
        </strong>

    </div>

</section>


<?php if ($user_role === "admin"): ?>

    <!-- Admin Statistics -->
    <section class="dashboard-section">

        <div class="dashboard-section-header">

            <div>

                <h2>System Overview</h2>

                <p>
                    Important statistics about your users.
                </p>

            </div>

            <a
                href="<?= $base_url ?>/dashboard/users.php"
                class="btn btn-secondary"
            >
                Manage Users
            </a>

        </div>

        <div class="stats-grid">

            <!-- Total Users -->
            <div class="stat-card">

                <div class="stat-icon purple">

                    <svg viewBox="0 0 24 24" fill="none"
                         stroke="currentColor" stroke-width="2"
                         stroke-linecap="round" stroke-linejoin="round">
                        <path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/>
                        <circle cx="10" cy="7" r="4"/>
                        <path d="M20 21v-2a4 4 0 0 0-3-3.87"/>
                        <path d="M17 3.13a4 4 0 0 1 0 7.75"/>
                    </svg>

                </div>

                <h3>Total Users</h3>

                <p class="stat-value">
                    <?= number_format($total_users) ?>
                </p>

                <p class="stat-description">
                    All registered accounts
                </p>

            </div>

            <!-- Administrators -->
            <div class="stat-card">

                <div class="stat-icon blue">

                    <svg viewBox="0 0 24 24" fill="none"
                         stroke="currentColor" stroke-width="2"
                         stroke-linecap="round" stroke-linejoin="round">
                        <path d="M12 2 20 6v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z"/>
                        <path d="m9 12 2 2 4-4"/>
                    </svg>

                </div>

                <h3>Administrators</h3>

                <p class="stat-value">
                    <?= number_format($total_admins) ?>
                </p>

                <p class="stat-description">
                    Accounts with admin access
                </p>

            </div>

            <!-- Regular Users -->
            <div class="stat-card">

                <div class="stat-icon green">

                    <svg viewBox="0 0 24 24" fill="none"
                         stroke="currentColor" stroke-width="2"
                         stroke-linecap="round" stroke-linejoin="round">
                        <circle cx="12" cy="8" r="4"/>
                        <path d="M5 21a7 7 0 0 1 14 0"/>
                    </svg>

                </div>

                <h3>Regular Users</h3>

                <p class="stat-value">
                    <?= number_format($total_regular_users) ?>
                </p>

                <p class="stat-description">
                    Standard user accounts
                </p>

            </div>

            <!-- Registered Today -->
            <div class="stat-card">

                <div class="stat-icon orange">

                    <svg viewBox="0 0 24 24" fill="none"
                         stroke="currentColor" stroke-width="2"
                         stroke-linecap="round" stroke-linejoin="round">
                        <rect x="3" y="4" width="18" height="17" rx="2"/>
                        <path d="M16 2v4M8 2v4M3 10h18"/>
                    </svg>

                </div>

                <h3>Registered Today</h3>

                <p class="stat-value">
                    <?= number_format($registered_today) ?>
                </p>

                <p class="stat-description">
                    New accounts today
                </p>

            </div>

            <!-- This Month -->
            <div class="stat-card">

                <div class="stat-icon purple">

                    <svg viewBox="0 0 24 24" fill="none"
                         stroke="currentColor" stroke-width="2"
                         stroke-linecap="round" stroke-linejoin="round">
                        <path d="M3 3v18h18"/>
                        <path d="m19 9-5 5-4-4-3 3"/>
                    </svg>

                </div>

                <h3>This Month</h3>

                <p class="stat-value">
                    <?= number_format($registered_this_month) ?>
                </p>

                <p class="stat-description">
                    Accounts registered this month
                </p>

            </div>

        </div>

    </section>

<?php endif; ?>


<!-- Main Dashboard Grid -->
<div class="dashboard-grid">

    <!-- Account Information -->
    <section class="dashboard-card">

        <div class="dashboard-section-header">

            <div>

                <h2>Account Information</h2>

                <p>Your account details and status.</p>

            </div>

            <div class="account-status">
                Active
            </div>

        </div>

        <div class="account-details">

            <div class="detail-row">

                <span>User ID</span>

                <strong>
                    #<?= $user_id ?>
                </strong>

            </div>

            <div class="detail-row">

                <span>Full Name</span>

                <strong>
                    <?= htmlspecialchars(
                        $current_user["name"],
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>
                </strong>

            </div>

            <div class="detail-row">

                <span>Email Address</span>

                <strong>
                    <?= htmlspecialchars(
                        $current_user["email"],
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>
                </strong>

            </div>

            <div class="detail-row">

                <span>Account Role</span>

                <strong class="role-label">
                    <?= htmlspecialchars(
                        ucfirst($user_role),
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>
                </strong>

            </div>

            <div class="detail-row">

                <span>Registered At</span>

                <strong>
                    <?= htmlspecialchars(
                        date(
                            "M j, Y",
                            strtotime($current_user["created_at"])
                        ),
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>
                </strong>

            </div>

        </div>

        <a
            href="<?= $base_url ?>/dashboard/profile.php"
            class="dashboard-link"
        >
            View My Profile →
        </a>

    </section>


    <!-- Recent Activity -->
    <section class="dashboard-card">

        <div class="dashboard-section-header">

            <div>

                <h2>Recent Activity</h2>

                <p>
                    Latest recorded account activities.
                </p>

            </div>

            <?php if ($user_role === "admin"): ?>

                <a
                    href="<?= $base_url ?>/dashboard/activity-logs.php"
                    class="dashboard-link"
                >
                    View All
                </a>

            <?php endif; ?>

        </div>

        <?php if (mysqli_num_rows($activity_result) > 0): ?>

            <div class="activity-list">

                <?php while (
                    $activity = mysqli_fetch_assoc($activity_result)
                ): ?>

                    <?php

                    // Map activity actions to CSS classes
                    $activity_classes = [
                        "registration" => "badge-registration",
                        "user_created" => "badge-user-created",
                        "login" => "badge-login",
                        "logout" => "badge-logout",
                        "profile_update" => "badge-profile-update",
                        "password_change" => "badge-password-change",
                        "user_updated" => "badge-user-updated",
                        "user_deleted" => "badge-user-deleted"
                    ];

                    $action = (string) $activity["action"];

                    $badge_class = $activity_classes[$action] ?? "";

                    ?>

                    <div class="activity-item">

                        <div class="activity-icon">

                            <svg viewBox="0 0 24 24" fill="none"
                                 stroke="currentColor" stroke-width="2"
                                 stroke-linecap="round" stroke-linejoin="round">
                                <circle cx="12" cy="12" r="9"/>
                                <path d="M12 7v5l3 2"/>
                            </svg>

                        </div>

                        <div class="activity-content">

                            <?php if ($user_role === "admin"): ?>

                                <strong>
                                    <?= htmlspecialchars(
                                        $activity["name"] ?? "Deleted or unavailable account",
                                        ENT_QUOTES,
                                        "UTF-8"
                                    ) ?>
                                </strong>

                            <?php endif; ?>

                            <span class="badge <?= htmlspecialchars(
                                $badge_class,
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>">

                                <?= htmlspecialchars(
                                    ucwords(str_replace("_", " ", $action)),
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>

                            </span>

                            <p>
                                <?= htmlspecialchars(
                                    $activity["description"],
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>
                            </p>

                            <small>
                                <?= htmlspecialchars(
                                    date(
                                        "M j, Y - g:i A",
                                        strtotime($activity["created_at"])
                                    ),
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>
                            </small>

                        </div>

                    </div>

                <?php endwhile; ?>

            </div>

        <?php else: ?>

            <div class="empty-state">
                No recent activity found.
            </div>

        <?php endif; ?>

        <?php mysqli_stmt_close($activity_stmt); ?>

    </section>


    <!-- Recent Registrations - Admin Only -->
    <?php if ($user_role === "admin"): ?>

        <section class="dashboard-card dashboard-full-width">

            <div class="dashboard-section-header">

                <div>

                    <h2>Recent Registrations</h2>

                    <p>
                        The five newest registered accounts.
                    </p>

                </div>

                <a
                    href="<?= $base_url ?>/dashboard/users.php"
                    class="dashboard-link"
                >
                    View All Users →
                </a>

            </div>

            <?php if (mysqli_num_rows($recent_users_result) > 0): ?>

                <div class="table-wrapper">

                    <table>

                        <thead>

                            <tr>
                                <th>ID</th>
                                <th>Name</th>
                                <th>Email</th>
                                <th>Role</th>
                                <th>Registered At</th>
                            </tr>

                        </thead>

                        <tbody>

                            <?php while (
                                $recent_user = mysqli_fetch_assoc($recent_users_result)
                            ): ?>

                                <tr>

                                    <td>
                                        #<?= (int) $recent_user["id"] ?>
                                    </td>

                                    <td>

                                        <strong>
                                            <?= htmlspecialchars(
                                                $recent_user["name"],
                                                ENT_QUOTES,
                                                "UTF-8"
                                            ) ?>
                                        </strong>

                                    </td>

                                    <td>
                                        <?= htmlspecialchars(
                                            $recent_user["email"],
                                            ENT_QUOTES,
                                            "UTF-8"
                                        ) ?>
                                    </td>

                                    <td>

                                        <span class="badge <?= $recent_user["role"] === "admin"
                                            ? "badge-admin"
                                            : "badge-user"
                                        ?>">

                                            <?= htmlspecialchars(
                                                ucfirst($recent_user["role"]),
                                                ENT_QUOTES,
                                                "UTF-8"
                                            ) ?>

                                        </span>

                                    </td>

                                    <td>
                                        <?= htmlspecialchars(
                                            date(
                                                "M j, Y",
                                                strtotime($recent_user["created_at"])
                                            ),
                                            ENT_QUOTES,
                                            "UTF-8"
                                        ) ?>
                                    </td>

                                </tr>

                            <?php endwhile; ?>

                        </tbody>

                    </table>

                </div>

            <?php else: ?>

                <div class="empty-state">
                    No registered users found.
                </div>

            <?php endif; ?>

            <?php mysqli_stmt_close($recent_users_stmt); ?>

        </section>

    <?php endif; ?>

</div>


<?php

// Load shared footer
require_once __DIR__ . "/../includes/footer.php";

?>
