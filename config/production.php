
<?php

// Production environment settings

define("APP_ENV", "production");

// Never display PHP errors to website visitors
ini_set("display_errors", "0");
ini_set("display_startup_errors", "0");

// Log errors instead
ini_set("log_errors", "1");
error_reporting(E_ALL);

// Production HTTPS setting
define("APP_HTTPS", true);

// Application configuration
define("APP_NAME", "PHP Management System");
