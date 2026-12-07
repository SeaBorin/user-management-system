
<?php

// Configure session security before starting the session

if (session_status() === PHP_SESSION_NONE) {

    // Prevent uninitialized session IDs
    ini_set("session.use_strict_mode", "1");

    // Only use cookies for session IDs
    ini_set("session.use_only_cookies", "1");

    // Prevent session IDs from appearing in URLs
    ini_set("session.use_trans_sid", "0");

    // Configure session cookie
    session_set_cookie_params([
        "lifetime" => 0,
        "path" => "/",
        "domain" => "",
        "secure" => false,
        "httponly" => true,
        "samesite" => "Lax"
    ]);

    // Start session
    session_start();

}

// Session inactivity limit: 30 minutes
$session_timeout = 1800;

// Check session inactivity
if (isset($_SESSION["last_activity"])) {

    if (
    !is_int($_SESSION["last_activity"]) ||
    time() - $_SESSION["last_activity"] > $session_timeout
    )  {

        // Clear session data
        $_SESSION = [];

        // Delete old session cookie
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

        // Destroy expired session
        session_destroy();

        // Start a fresh session
        session_start();

        // Generate a new session ID
        session_regenerate_id(true);

    }

}

// Update last activity time
$_SESSION["last_activity"] = time();

?>
