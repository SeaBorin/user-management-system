
<?php

/**
 * Record an activity performed in the system.
 *
 * @param mysqli $conn Database connection
 * @param int|null $user_id User ID
 * @param string $action Activity type
 * @param string $description Activity details
 */

function logActivity(
    mysqli $conn,
    ?int $user_id,
    string $action,
    string $description
): void {

    // Get IP address
    $ip_address = $_SERVER["REMOTE_ADDR"] ?? null;

    // Get browser information
    $user_agent = $_SERVER["HTTP_USER_AGENT"] ?? null;

    // Insert activity into database
    $sql = "INSERT INTO activity_logs
            (user_id, action, description, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?)";

    $stmt = mysqli_prepare($conn, $sql);

    mysqli_stmt_bind_param(
        $stmt,
        "issss",
        $user_id,
        $action,
        $description,
        $ip_address,
        $user_agent
    );

    mysqli_stmt_execute($stmt);

    mysqli_stmt_close($stmt);
}
