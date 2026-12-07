
<?php

// Load CSRF helper
require_once __DIR__ . "/csrf.php";

// Page title
$page_title = $page_title ?? "Dashboard";

// Get current user information
$layout_user_name = $_SESSION["user_name"] ?? "User";
$layout_user_role = $_SESSION["user_role"] ?? "user";

// Validate user name
if (
    !is_string($layout_user_name) ||
    trim($layout_user_name) === ""
) {
    $layout_user_name = "User";
}

// Validate user role
if (!is_string($layout_user_role)) {
    $layout_user_role = "user";
}

// Current page
$current_page = basename($_SERVER["PHP_SELF"] ?? "");

// Generate logout CSRF token
$logout_token = generateCsrfToken();

// Project base URL
$base_url = "/php-management-system";

$escaped_base_url = htmlspecialchars(
    $base_url,
    ENT_QUOTES,
    "UTF-8"
);

// Navigation active states
$dashboard_active = $current_page === "index.php";

$users_active = in_array($current_page, [
    "users.php",
    "add-user.php",
    "edit-user.php"
], true);

$activity_active = $current_page === "activity-logs.php";

$profile_active = in_array($current_page, [
    "profile.php",
    "edit-profile.php"
], true);

$password_active = $current_page === "change-password.php";

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>
        <?= htmlspecialchars($page_title, ENT_QUOTES, "UTF-8") ?>
        | Management System
    </title>

    <link
        rel="stylesheet"
        href="<?= $escaped_base_url ?>/assets/css/style.css"
    >

</head>

<body>

<div class="app-shell">

    <!-- Sidebar -->
    <aside class="sidebar">

        <!-- Brand -->
        <a
            href="<?= $escaped_base_url ?>/dashboard/index.php"
            class="brand"
        >

            <span class="brand-icon">

                <svg
                    width="25"
                    height="25"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    aria-hidden="true"
                >
                    <rect x="3" y="3" width="18" height="18" rx="5"/>
                    <path d="M8 8h8M8 12h8M8 16h5"/>
                </svg>

            </span>

            <span class="brand-text">
                PHP Management
            </span>

        </a>


        <!-- Main Navigation -->
        <div class="sidebar-section">

            <p class="sidebar-label">MAIN MENU</p>

            <nav class="sidebar-nav" aria-label="Main navigation">

                <!-- Dashboard -->
                <a
                    href="<?= $escaped_base_url ?>/dashboard/index.php"
                    class="<?= $dashboard_active ? "active" : "" ?>"
                    <?= $dashboard_active ? 'aria-current="page"' : "" ?>
                >

                    <span class="nav-icon">

                        <svg
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                            aria-hidden="true"
                        >
                            <rect x="3" y="3" width="7" height="7" rx="1"/>
                            <rect x="14" y="3" width="7" height="7" rx="1"/>
                            <rect x="14" y="14" width="7" height="7" rx="1"/>
                            <rect x="3" y="14" width="7" height="7" rx="1"/>
                        </svg>

                    </span>

                    <span>Dashboard</span>

                </a>


                <?php if ($layout_user_role === "admin"): ?>

                    <!-- User Management -->
                    <a
                        href="<?= $escaped_base_url ?>/dashboard/users.php"
                        class="<?= $users_active ? "active" : "" ?>"
                        <?= $users_active ? 'aria-current="page"' : "" ?>
                    >

                        <span class="nav-icon">

                            <svg
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                stroke-width="2"
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                aria-hidden="true"
                            >
                                <path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/>
                                <circle cx="10" cy="7" r="4"/>
                                <path d="M20 21v-2a4 4 0 0 0-3-3.87"/>
                                <path d="M17 3.13a4 4 0 0 1 0 7.75"/>
                            </svg>

                        </span>

                        <span>User Management</span>

                    </a>


                    <!-- Activity Logs -->
                    <a
                        href="<?= $escaped_base_url ?>/dashboard/activity-logs.php"
                        class="<?= $activity_active ? "active" : "" ?>"
                        <?= $activity_active ? 'aria-current="page"' : "" ?>
                    >

                        <span class="nav-icon">

                            <svg
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                stroke-width="2"
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                aria-hidden="true"
                            >
                                <path d="M3 3v18h18"/>
                                <path d="m19 9-5 5-4-4-3 3"/>
                            </svg>

                        </span>

                        <span>Activity Logs</span>

                    </a>

                <?php endif; ?>

            </nav>

        </div>


        <!-- Account Navigation -->
        <div class="sidebar-section">

            <p class="sidebar-label">ACCOUNT</p>

            <nav class="sidebar-nav" aria-label="Account navigation">

                <!-- My Profile -->
                <a
                    href="<?= $escaped_base_url ?>/dashboard/profile.php"
                    class="<?= $profile_active ? "active" : "" ?>"
                    <?= $profile_active ? 'aria-current="page"' : "" ?>
                >

                    <span class="nav-icon">

                        <svg
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                            aria-hidden="true"
                        >
                            <circle cx="12" cy="8" r="4"/>
                            <path d="M5 21a7 7 0 0 1 14 0"/>
                        </svg>

                    </span>

                    <span>My Profile</span>

                </a>


                <!-- Change Password -->
                <a
                    href="<?= $escaped_base_url ?>/dashboard/change-password.php"
                    class="<?= $password_active ? "active" : "" ?>"
                    <?= $password_active ? 'aria-current="page"' : "" ?>
                >

                    <span class="nav-icon">

                        <svg
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                            aria-hidden="true"
                        >
                            <rect x="3" y="11" width="18" height="11" rx="2"/>
                            <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                            <path d="M12 15v3"/>
                        </svg>

                    </span>

                    <span>Change Password</span>

                </a>

            </nav>

        </div>


        <!-- Sidebar Footer -->
        <div class="sidebar-footer">

            <div class="sidebar-footer-content">

                <span class="status-dot"></span>

                <span>System Online</span>

            </div>

            <small>
                PHP Management System
            </small>

        </div>

    </aside>


    <!-- Main Area -->
    <div class="main-area">

        <!-- Topbar -->
        <header class="topbar">

            <div class="topbar-heading">

                <h1>
                    <?= htmlspecialchars(
                        $page_title,
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>
                </h1>

                <p>
                    Welcome back to your management workspace.
                </p>

            </div>


            <div class="topbar-actions">

                <!-- User Information -->
                <div class="user-info">

                    <div class="user-avatar">

                        <?= htmlspecialchars(
                            strtoupper(substr($layout_user_name, 0, 1)),
                            ENT_QUOTES,
                            "UTF-8"
                        ) ?>

                    </div>

                    <div class="user-details">

                        <strong>
                            <?= htmlspecialchars(
                                $layout_user_name,
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>
                        </strong>

                        <span>
                            <?= htmlspecialchars(
                                ucfirst($layout_user_role),
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>
                        </span>

                    </div>

                </div>


                <!-- Secure Logout -->
                <form
                    action="<?= $escaped_base_url ?>/auth/logout.php"
                    method="POST"
                >

                    <input
                        type="hidden"
                        name="csrf_token"
                        value="<?= htmlspecialchars(
                            $logout_token,
                            ENT_QUOTES,
                            "UTF-8"
                        ) ?>"
                    >

                    <button
                        type="submit"
                        class="btn btn-danger"
                        aria-label="Log out of your account"
                    >

                        <svg
                            width="17"
                            height="17"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                            aria-hidden="true"
                        >
                            <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
                            <path d="M16 17l5-5-5-5"/>
                            <path d="M21 12H9"/>
                        </svg>

                        Logout

                    </button>

                </form>

            </div>

        </header>


        <!-- Page Content -->
        <main class="page-content">
