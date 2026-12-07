
<?php

// Load secure session configuration
require_once __DIR__ . "/session.php";

// Generate CSRF token
function generateCsrfToken(): string
{
    if (
        !isset($_SESSION["csrf_token"]) ||
        !is_string($_SESSION["csrf_token"]) ||
        $_SESSION["csrf_token"] === ""
    ) {

        $_SESSION["csrf_token"] = bin2hex(
            random_bytes(32)
        );

    }

    return $_SESSION["csrf_token"];
}

// Verify CSRF token
function verifyCsrfToken($token): bool
{
    if (
        !isset($_SESSION["csrf_token"]) ||
        !is_string($_SESSION["csrf_token"]) ||
        !is_string($token)
    ) {
        return false;
    }

    return hash_equals(
        $_SESSION["csrf_token"],
        $token
    );
}
