
<?php

require_once __DIR__ . "/../includes/session.php";
require_once __DIR__ . "/../config/database.php";
require_once __DIR__ . "/../includes/csrf.php";

// Check login
if (!isset($_SESSION["user_id"])) {
    header("Location: ../auth/login.php");
    exit;
}

// Get current user ID
$current_user_id = (int) $_SESSION["user_id"];

// Fetch current user information
$user_sql = "
    SELECT name, role
    FROM users
    WHERE id = ?
";

$user_stmt = mysqli_prepare($conn, $user_sql);

mysqli_stmt_bind_param(
    $user_stmt,
    "i",
    $current_user_id
);

mysqli_stmt_execute($user_stmt);

$user_result = mysqli_stmt_get_result($user_stmt);
$current_user = mysqli_fetch_assoc($user_result);

mysqli_stmt_close($user_stmt);

// Check whether account exists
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

// Refresh session information
$_SESSION["user_name"] = $current_user["name"];
$_SESSION["user_role"] = $current_user["role"];

// Admin access only
if ($current_user["role"] !== "admin") {

    http_response_code(403);
    exit("Access denied. Admins only.");

}

// Generate CSRF token
$csrf_token = generateCsrfToken();

// Get search keyword
$search_input = $_GET["search"] ?? "";

$search = is_string($search_input)
    ? trim($search_input)
    : "";

// Get selected role
$role_input = $_GET["role"] ?? "all";

$role = is_string($role_input)
    ? $role_input
    : "all";

// Validate role
if (!in_array($role, ["all", "admin", "user"], true)) {
    $role = "all";
}

// Pagination
$limit = 5;

$page_input = $_GET["page"] ?? 1;

$page = filter_var(
    $page_input,
    FILTER_VALIDATE_INT
);

if ($page === false || $page < 1) {
    $page = 1;
}

// Search pattern
$search_term = "%" . $search . "%";

// Count matching users
$count_sql = "
    SELECT COUNT(*) AS total
    FROM users
    WHERE (? = '' OR name LIKE ? OR email LIKE ?)
    AND (? = 'all' OR role = ?)
";

$count_stmt = mysqli_prepare($conn, $count_sql);

mysqli_stmt_bind_param(
    $count_stmt,
    "sssss",
    $search,
    $search_term,
    $search_term,
    $role,
    $role
);

mysqli_stmt_execute($count_stmt);

$count_result = mysqli_stmt_get_result($count_stmt);
$count_data = mysqli_fetch_assoc($count_result);

$total_users = (int) $count_data["total"];

mysqli_stmt_close($count_stmt);

// Calculate pagination
$total_pages = max(
    1,
    (int) ceil($total_users / $limit)
);

if ($page > $total_pages) {
    $page = $total_pages;
}

$offset = ($page - 1) * $limit;

// Fetch users
$sql = "
    SELECT id, name, email, role, created_at
    FROM users
    WHERE (? = '' OR name LIKE ? OR email LIKE ?)
    AND (? = 'all' OR role = ?)
    ORDER BY id DESC
    LIMIT ? OFFSET ?
";

$stmt = mysqli_prepare($conn, $sql);

mysqli_stmt_bind_param(
    $stmt,
    "sssssii",
    $search,
    $search_term,
    $search_term,
    $role,
    $role,
    $limit,
    $offset
);

mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);

// Pagination URL
function pageUrl(
    int $page,
    string $search,
    string $role
): string {

    return "users.php?" . http_build_query([
        "page" => $page,
        "search" => $search,
        "role" => $role
    ]);

}

// Page title
$page_title = "User Management";

// Load shared header
require_once __DIR__ . "/../includes/header.php";

?>

<!-- Page Heading -->
<section class="page-heading">

    <div>

        <span class="welcome-label">
            ADMINISTRATION
        </span>

        <h2>User Management</h2>

        <p>
            Manage accounts, search users, and control account permissions.
        </p>

    </div>

</section>


<!-- Success Message -->
<?php if (
    isset($_GET["deleted"]) &&
    $_GET["deleted"] === "1"
): ?>

    <div class="alert alert-success">
        User deleted successfully!
    </div>

<?php endif; ?>


<!-- User Management Card -->
<section class="dashboard-card users-management-card">

    <!-- Card Header -->
    <div class="dashboard-section-header">

        <div>

            <h2>All Users</h2>

            <p>
                <?= number_format($total_users) ?> matching accounts
            </p>

        </div>

        <a
            href="add-user.php"
            class="btn btn-primary"
        >
            <span aria-hidden="true">+</span>
            Add New User
        </a>

    </div>


    <!-- Search and Filter -->
    <form
        method="GET"
        action="users.php"
        class="user-filter-form"
    >

        <div class="filter-search">

            <label for="search">
                Search Users
            </label>

            <input
                type="text"
                id="search"
                name="search"
                placeholder="Search by name or email..."
                value="<?= htmlspecialchars(
                    $search,
                    ENT_QUOTES,
                    "UTF-8"
                ) ?>"
            >

        </div>

        <div class="filter-role">

            <label for="role">
                Filter by Role
            </label>

            <select id="role" name="role">

                <option
                    value="all"
                    <?= $role === "all" ? "selected" : "" ?>
                >
                    All Users
                </option>

                <option
                    value="admin"
                    <?= $role === "admin" ? "selected" : "" ?>
                >
                    Administrators
                </option>

                <option
                    value="user"
                    <?= $role === "user" ? "selected" : "" ?>
                >
                    Regular Users
                </option>

            </select>

        </div>

        <div class="filter-actions">

            <button
                type="submit"
                class="btn btn-primary"
            >
                Search
            </button>

            <a
                href="users.php"
                class="btn btn-secondary"
            >
                Reset
            </a>

        </div>

    </form>


    <!-- Users Table -->
    <div class="table-wrapper users-table-wrapper">

        <table>

            <thead>

                <tr>

                    <th>ID</th>
                    <th>User</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Created At</th>
                    <th>Actions</th>

                </tr>

            </thead>

            <tbody>

                <?php if (mysqli_num_rows($result) > 0): ?>

                    <?php while (
                        $user = mysqli_fetch_assoc($result)
                    ): ?>

                        <tr>

                            <td>
                                #<?= (int) $user["id"] ?>
                            </td>

                            <td>

                                <div class="user-table-name">

                                    <div class="table-avatar">

                                        <?= htmlspecialchars(
                                            strtoupper(
                                                substr($user["name"], 0, 1)
                                            ),
                                            ENT_QUOTES,
                                            "UTF-8"
                                        ) ?>

                                    </div>

                                    <strong>
                                        <?= htmlspecialchars(
                                            $user["name"],
                                            ENT_QUOTES,
                                            "UTF-8"
                                        ) ?>
                                    </strong>

                                </div>

                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    $user["email"],
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>
                            </td>

                            <td>

                                <span class="badge <?= $user["role"] === "admin"
                                    ? "badge-admin"
                                    : "badge-user"
                                ?>">

                                    <?= htmlspecialchars(
                                        ucfirst($user["role"]),
                                        ENT_QUOTES,
                                        "UTF-8"
                                    ) ?>

                                </span>

                            </td>

                            <td>
                                <?= htmlspecialchars(
                                    date(
                                        "M j, Y",
                                        strtotime($user["created_at"])
                                    ),
                                    ENT_QUOTES,
                                    "UTF-8"
                                ) ?>
                            </td>

                            <td>

                                <div class="user-actions">

                                    <a
                                        href="edit-user.php?id=<?= (int) $user["id"] ?>"
                                        class="btn btn-secondary btn-small"
                                    >
                                        Edit
                                    </a>

                                    <?php if (
                                        (int) $user["id"] !== $current_user_id
                                    ): ?>

                                        <form
                                            method="POST"
                                            action="delete-user.php"
                                            onsubmit="return confirm('Are you sure you want to delete this user?');"
                                        >

                                            <input
                                                type="hidden"
                                                name="id"
                                                value="<?= (int) $user["id"] ?>"
                                            >

                                            <input
                                                type="hidden"
                                                name="csrf_token"
                                                value="<?= htmlspecialchars(
                                                    $csrf_token,
                                                    ENT_QUOTES,
                                                    "UTF-8"
                                                ) ?>"
                                            >

                                            <button
                                                type="submit"
                                                class="btn btn-danger btn-small"
                                            >
                                                Delete
                                            </button>

                                        </form>

                                    <?php else: ?>

                                        <span class="current-account-label">
                                            You
                                        </span>

                                    <?php endif; ?>

                                </div>

                            </td>

                        </tr>

                    <?php endwhile; ?>

                <?php else: ?>

                    <tr>

                        <td colspan="6">

                            <div class="empty-state">

                                <strong>No users found</strong>

                                <p>
                                    Try changing your search or role filter.
                                </p>

                            </div>

                        </td>

                    </tr>

                <?php endif; ?>

            </tbody>

        </table>

    </div>

    <?php mysqli_stmt_close($stmt); ?>


    <!-- Pagination -->
    <?php if ($total_pages > 1): ?>

        <div class="users-pagination">

            <p>
                Page <?= $page ?> of <?= $total_pages ?>
            </p>

            <div class="pagination">

                <?php if ($page > 1): ?>

                    <a href="<?= htmlspecialchars(
                        pageUrl($page - 1, $search, $role),
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>">
                        Previous
                    </a>

                <?php endif; ?>

                <?php for (
                    $i = 1;
                    $i <= $total_pages;
                    $i++
                ): ?>

                    <?php if ($i === $page): ?>

                        <span class="active">
                            <?= $i ?>
                        </span>

                    <?php else: ?>

                        <a href="<?= htmlspecialchars(
                            pageUrl($i, $search, $role),
                            ENT_QUOTES,
                            "UTF-8"
                        ) ?>">
                            <?= $i ?>
                        </a>

                    <?php endif; ?>

                <?php endfor; ?>

                <?php if ($page < $total_pages): ?>

                    <a href="<?= htmlspecialchars(
                        pageUrl($page + 1, $search, $role),
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>">
                        Next
                    </a>

                <?php endif; ?>

            </div>

        </div>

    <?php endif; ?>

</section>


<?php

// Load shared footer
require_once __DIR__ . "/../includes/footer.php";

?>
