
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";

// Check login
if (!isset($_SESSION["user_id"])) {
    header("Location: ../auth/login.php");
    exit;
}

$user_id = (int) $_SESSION["user_id"];

// Get current user information
$user_sql = "SELECT name, role FROM users WHERE id = ?";

$user_stmt = mysqli_prepare($conn, $user_sql);

mysqli_stmt_bind_param($user_stmt, "i", $user_id);
mysqli_stmt_execute($user_stmt);

$user_result = mysqli_stmt_get_result($user_stmt);
$current_user = mysqli_fetch_assoc($user_result);

mysqli_stmt_close($user_stmt);

// Check whether account still exists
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
                "samesite" => $params["samesite"] ?? "Lax"
            ]
        );
    }

    session_destroy();

    header("Location: ../auth/login.php");
    exit;
}

// Refresh session information
$_SESSION["user_name"] = $current_user["name"];
$_SESSION["user_role"] = $current_user["role"];

// Only admins can view activity logs
if ($current_user["role"] !== "admin") {
    http_response_code(403);
    exit("Access denied. Admins only.");
}

// Available activity types
$allowed_actions = [
    "registration",
    "login",
    "logout",
    "profile_update",
    "password_change",
    "user_created",
    "user_updated",
    "user_deleted"
];

// Get search and filter values
$search = $_GET["search"] ?? "";
$action = $_GET["action"] ?? "";

// Validate search input
if (!is_string($search)) {
    $search = "";
}

$search = trim($search);

// Validate activity filter
if (
    !is_string($action) ||
    !in_array($action, $allowed_actions, true)
) {
    $action = "";
}

// Pagination settings
$records_per_page = 10;

$page = filter_input(INPUT_GET, "page", FILTER_VALIDATE_INT);

if (!$page || $page < 1) {
    $page = 1;
}

$offset = ($page - 1) * $records_per_page;

// Search keyword
$search_term = "%" . $search . "%";

// Count matching activity records
$count_sql = "
    SELECT COUNT(*) AS total
    FROM activity_logs al
    LEFT JOIN users u ON al.user_id = u.id
    WHERE (? = '' OR al.action = ?)
    AND (
        ? = ''
        OR al.description LIKE ?
        OR al.ip_address LIKE ?
        OR u.name LIKE ?
        OR u.email LIKE ?
    )
";

$count_stmt = mysqli_prepare($conn, $count_sql);

mysqli_stmt_bind_param(
    $count_stmt,
    "sssssss",
    $action,
    $action,
    $search,
    $search_term,
    $search_term,
    $search_term,
    $search_term
);

mysqli_stmt_execute($count_stmt);

$count_result = mysqli_stmt_get_result($count_stmt);
$count_data = mysqli_fetch_assoc($count_result);

$total_records = (int) $count_data["total"];

mysqli_stmt_close($count_stmt);

// Calculate pagination
$total_pages = max(
    1,
    (int) ceil($total_records / $records_per_page)
);

// Keep page within valid range
if ($page > $total_pages) {
    $page = $total_pages;
}

$offset = ($page - 1) * $records_per_page;

// Get activity records
$sql = "
    SELECT
        al.id,
        al.user_id,
        al.action,
        al.description,
        al.ip_address,
        al.user_agent,
        al.created_at,
        u.name AS user_name,
        u.email AS user_email
    FROM activity_logs al
    LEFT JOIN users u ON al.user_id = u.id
    WHERE (? = '' OR al.action = ?)
    AND (
        ? = ''
        OR al.description LIKE ?
        OR al.ip_address LIKE ?
        OR u.name LIKE ?
        OR u.email LIKE ?
    )
    ORDER BY al.created_at DESC, al.id DESC
    LIMIT ? OFFSET ?
";

$stmt = mysqli_prepare($conn, $sql);

mysqli_stmt_bind_param(
    $stmt,
    "sssssssii",
    $action,
    $action,
    $search,
    $search_term,
    $search_term,
    $search_term,
    $search_term,
    $records_per_page,
    $offset
);

mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);

// Pagination URL helper
function pageUrl($page, $search, $action)
{
    return "activity-logs.php?" . http_build_query([
        "page" => $page,
        "search" => $search,
        "action" => $action
    ]);
}

// Page title
$page_title = "Activity Logs";

// Load shared header
require_once __DIR__ . "/../includes/header.php";

?>

<div class="page-heading">

    <div>

        <h2>Activity Logs</h2>

        <p>
            Monitor user actions and security-related activities.
        </p>

    </div>

    <a href="index.php" class="btn btn-secondary">
        Back to Dashboard
    </a>

</div>

<!-- Search and Filter -->
<div class="card">

    <h3>Search and Filter Activities</h3>

    <form method="GET" action="">

        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 15px; align-items: end;">

            <div class="form-group">

                <label for="search">
                    Search Activities
                </label>

                <input
                    type="text"
                    id="search"
                    name="search"
                    placeholder="Name, email, description or IP"
                    value="<?= htmlspecialchars(
                        $search,
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                >

            </div>

            <div class="form-group">

                <label for="action">
                    Activity Type
                </label>

                <select id="action" name="action">

                    <option value="">
                        All Activities
                    </option>

                    <?php foreach ($allowed_actions as $item): ?>

                        <option
                            value="<?= htmlspecialchars(
                                $item,
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>"
                            <?= $action === $item ? "selected" : "" ?>
                        >
                            <?= htmlspecialchars(
                                ucwords(str_replace("_", " ", $item)),
                                ENT_QUOTES,
                                "UTF-8"
                            ) ?>
                        </option>

                    <?php endforeach; ?>

                </select>

            </div>

            <div style="display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 20px;">

                <button type="submit" class="btn btn-primary">
                    Search
                </button>

                <a
                    href="activity-logs.php"
                    class="btn btn-secondary"
                >
                    Clear Filters
                </a>

            </div>

        </div>

    </form>

</div>

<!-- Activity Statistics -->
<div class="stats-grid">

    <div class="stat-card">

        <h3>Total Records</h3>

        <p class="stat-number">
            <?= number_format($total_records) ?>
        </p>

    </div>

</div>

<!-- Activity Table -->
<div class="card">

    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 20px;">

        <div>

            <h3>Activity Records</h3>

            <p>
                Showing the latest matching activities.
            </p>

        </div>

        <strong>
            <?= number_format($total_records) ?> records found
        </strong>

    </div>

    <?php if (mysqli_num_rows($result) > 0): ?>

        <div class="table-wrapper">

            <table>

                <thead>

                    <tr>
                        <th>ID</th>
                        <th>User</th>
                        <th>Activity</th>
                        <th>Description</th>
                        <th>IP Address</th>
                        <th>Browser Information</th>
                        <th>Date and Time</th>
                    </tr>

                </thead>

                <tbody>

                    <?php while ($log = mysqli_fetch_assoc($result)): ?>

                        <tr>

                            <td>
                                <strong>
                                    #<?= (int) $log["id"] ?>
                                </strong>
                            </td>

                            <td>

                                <?php if ($log["user_name"] !== null): ?>

                                    <strong>
                                        <?= htmlspecialchars(
                                            $log["user_name"],
                                            ENT_QUOTES,
                                            "UTF-8"
                                        ) ?>
                                    </strong>

                                    <br>

                                    <small>
                                        <?= htmlspecialchars(
                                            $log["user_email"],
                                            ENT_QUOTES,
                                            "UTF-8"
                                        ) ?>
                                    </small>

                                <?php else: ?>

                                    <strong>
                                        Deleted or unavailable account
                                    </strong>

                                    <?php if ($log["user_id"] !== null): ?>

                                        <br>

                                        <small>
                                            User ID:
                                            <?= (int) $log["user_id"] ?>
                                        </small>

                                    <?php endif; ?>

                                <?php endif; ?>

                            </td>

                            <td>

                                <span class="badge">

                                    <?= htmlspecialchars(
                                        ucwords(
                                            str_replace(
                                                "_",
                                                " ",
                                                $log["action"]
                                            )
                                        ),
                                        ENT_QUOTES,
                                        "UTF-8"
                                    ) ?>

                                </span>

                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    $log["description"],
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>
                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    $log["ip_address"] ?? "N/A",
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>
                            </td>

                            <td>
                                <small>
                                    <?= htmlspecialchars(
                                        $log["user_agent"] ?? "N/A",
                                        ENT_QUOTES,
                                        "UTF-8"
                                    ) ?>
                                </small>
                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    $log["created_at"],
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

        <div class="alert">
            No activity records found. Try changing your search or filters.
        </div>

    <?php endif; ?>

    <!-- Close activity statement exactly once -->
    <?php mysqli_stmt_close($stmt); ?>

    <!-- Pagination -->
    <div style="margin-top: 25px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 15px;">

        <p>
            Page <strong><?= $page ?></strong>
            of <strong><?= $total_pages ?></strong>
        </p>

        <div style="display: flex; gap: 10px;">

            <?php if ($page > 1): ?>

                <a
                    href="<?= htmlspecialchars(
                        pageUrl($page - 1, $search, $action),
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    class="btn btn-secondary"
                >
                    Previous
                </a>

            <?php endif; ?>

            <?php if ($page < $total_pages): ?>

                <a
                    href="<?= htmlspecialchars(
                        pageUrl($page + 1, $search, $action),
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    class="btn btn-primary"
                >
                    Next
                </a>

            <?php endif; ?>

        </div>

    </div>

</div>

<?php

require_once __DIR__ . "/../includes/footer.php";

?>
