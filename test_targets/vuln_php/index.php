<?php
/**
 * VulnShop — Deliberately Vulnerable PHP Web Application
 * FOR TESTING SCscan ONLY — Do NOT deploy on any live server.
 *
 * Vulnerabilities included:
 *  - SQL Injection (login, search, product view)
 *  - Reflected & Stored XSS
 *  - Command Injection
 *  - Local File Inclusion
 *  - Path Traversal
 *  - Insecure File Upload
 *  - Hard-coded credentials & API keys
 *  - Weak cryptography (MD5, rand)
 *  - Insecure deserialization
 *  - Debug mode enabled
 */

// ─── HARD-CODED SECRETS ───────────────────────────────────────────────────────
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', 'supersecret123');   // [VULN] hard-coded DB password
define('DB_NAME', 'vulnshop');

$api_key    = "sk-ABCDEF1234567890abcdef";     // [VULN] hard-coded API key
$secret_key = "my_super_secret_jwt_key";       // [VULN] hard-coded JWT secret
$STRIPE_KEY = "sk_live_FAKEKEYFORTESTING12345"; // [VULN] stripe-like key

// ─── DEBUG MODE ───────────────────────────────────────────────────────────────
define('DEBUG', True);   // [VULN] debug enabled
error_reporting(E_ALL);
ini_set('display_errors', 1);

// ─── DATABASE ─────────────────────────────────────────────────────────────────
// NOTE: we use mysqli_connect for demo; in real run this won't connect,
//       the point is static analysis catching the patterns.
// $db = mysqli_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME);

session_start();

$page = $_GET['page'] ?? 'home';
$action = $_POST['action'] ?? '';

// ─── ROUTER ───────────────────────────────────────────────────────────────────
switch ($page) {
    case 'login':   handle_login();   break;
    case 'search':  handle_search();  break;
    case 'product': handle_product(); break;
    case 'upload':  handle_upload();  break;
    case 'cmd':     handle_cmd();     break;
    case 'include': handle_include(); break;
    case 'profile': handle_profile(); break;
    case 'comment': handle_comment(); break;
    default:        show_home();      break;
}

// ─── LOGIN — SQLi ─────────────────────────────────────────────────────────────
function handle_login() {
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    // [VULN] SQL Injection — direct string interpolation
    $query = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
    // $result = mysqli_query($GLOBALS['db'], $query);

    // [VULN] MD5 for password hashing
    $hashed = md5($password);

    // [VULN] XSS — echoing username back without escaping
    echo "<p>Welcome, $username!</p>";

    // [VULN] Weak random for session token
    $session_token = rand(1000, 9999);
    $_SESSION['token'] = $session_token;
}

// ─── SEARCH — SQLi + XSS ──────────────────────────────────────────────────────
function handle_search() {
    $keyword = $_GET['q'] ?? '';

    // [VULN] SQL Injection via string concatenation
    $sql = "SELECT * FROM products WHERE name LIKE '%" . $keyword . "%'";
    // $result = mysqli_query($GLOBALS['db'], $sql);

    // [VULN] Reflected XSS
    echo "<h2>Results for: " . $keyword . "</h2>";
    echo "<p>Search: $keyword</p>";
}

// ─── PRODUCT VIEW — SQLi ──────────────────────────────────────────────────────
function handle_product() {
    $id = $_GET['id'] ?? '1';

    // [VULN] SQL Injection — no parameterization
    $query = "SELECT * FROM products WHERE id = " . $id;
    // $row = mysqli_fetch_assoc(mysqli_query($GLOBALS['db'], $query));

    // [VULN] XSS via direct output
    echo "<h1>" . $_GET['name'] . "</h1>";
}

// ─── FILE UPLOAD — Unrestricted ───────────────────────────────────────────────
function handle_upload() {
    if (!empty($_FILES['userfile'])) {
        $filename = $_FILES['userfile']['name'];
        $tmpfile  = $_FILES['userfile']['tmp_name'];

        // [VULN] Unrestricted file upload — no extension check, no MIME validation
        // [VULN] Trusting client-provided MIME type
        $mime = $_FILES['userfile']['type'];
        $dest = "uploads/" . $filename;

        move_uploaded_file($tmpfile, $dest);
        echo "Uploaded to: $dest";
    }
}

// ─── COMMAND INJECTION ────────────────────────────────────────────────────────
function handle_cmd() {
    $host = $_GET['host'] ?? 'localhost';

    // [VULN] Command injection — user input passed directly to shell
    $output = shell_exec("ping -c 4 " . $host);
    echo "<pre>$output</pre>";

    // [VULN] Another CMDi via system()
    $tool = $_GET['tool'] ?? 'ls';
    system("which " . $tool);
}

// ─── LOCAL FILE INCLUSION ─────────────────────────────────────────────────────
function handle_include() {
    $template = $_GET['template'] ?? 'home';

    // [VULN] LFI — user controls the included file path
    include("templates/" . $template . ".php");

    // [VULN] Direct LFI without sanitization
    $lang = $_REQUEST['lang'] ?? 'en';
    include($lang . ".php");
}

// ─── PATH TRAVERSAL — File Read ───────────────────────────────────────────────
function handle_profile() {
    $username = $_GET['user'] ?? 'guest';

    // [VULN] Path traversal — no basename() stripping
    $profile_file = "profiles/" . $username . ".txt";
    $content = file_get_contents($profile_file);
    echo $content;

    // [VULN] Direct file read from user input
    $logfile = $_GET['log'] ?? 'app.log';
    readfile("logs/" . $logfile);
}

// ─── STORED XSS via Comment System ───────────────────────────────────────────
function handle_comment() {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $comment = $_POST['comment'] ?? '';
        $author  = $_POST['author'] ?? 'Anonymous';

        // [VULN] Stored XSS — saves unescaped HTML to file
        file_put_contents("comments.txt", "<b>$author</b>: $comment\n", FILE_APPEND);
    }

    // [VULN] Reading and echoing stored data without escaping
    $comments = file_get_contents("comments.txt");
    echo $comments;
}

// ─── HOME PAGE ────────────────────────────────────────────────────────────────
function show_home() {
    echo "<!DOCTYPE html><html><body>";
    echo "<h1>VulnShop Demo</h1>";
    echo "<ul>";
    echo "<li><a href='?page=login'>Login</a></li>";
    echo "<li><a href='?page=search&q=shoes'>Search</a></li>";
    echo "<li><a href='?page=product&id=1'>Product</a></li>";
    echo "<li><a href='?page=upload'>Upload</a></li>";
    echo "<li><a href='?page=cmd&host=localhost'>Ping</a></li>";
    echo "<li><a href='?page=include&template=home'>Include</a></li>";
    echo "<li><a href='?page=profile&user=admin'>Profile</a></li>";
    echo "</ul></body></html>";
}
