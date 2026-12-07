
<?php

require_once __DIR__ . "/config.php";

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    $conn = mysqli_connect(
        $db_host,
        $db_username,
        $db_password,
        $db_database,
        $db_port
    );

    mysqli_set_charset($conn, "utf8mb4");

} catch (mysqli_sql_exception $e) {

    error_log($e->getMessage());

    http_response_code(500);

    exit("Database connection failed. Please try again later.");
}
