
<?php

// Load secure session configuration
require_once __DIR__ . "/includes/session.php";

// Check whether the user is logged in
if (isset($_SESSION["user_id"])) {

    // Redirect logged-in users to dashboard
    header("Location: dashboard/index.php");
    exit;

}

// Redirect visitors to login
header("Location: auth/login.php");
exit;

