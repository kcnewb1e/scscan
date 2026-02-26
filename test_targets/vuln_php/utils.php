<?php
/**
 * utils.php — Utility Functions
 * Vulnerabilities: path traversal, weak crypto, insecure rand, eval injection
 */

// ─── PATH TRAVERSAL ───────────────────────────────────────────────────────────
function read_template($name) {
    // [VULN] Path traversal — no basename(), user can supply ../../etc/passwd
    $path = "templates/" . $_GET['template'];
    return file_get_contents($path);
}

function get_user_file($username) {
    // [VULN] Path traversal via username parameter
    $filepath = "/var/www/users/" . $username . "/data.json";
    return file_get_contents($filepath);
}

// ─── EVAL INJECTION ───────────────────────────────────────────────────────────
function render_dynamic($template_str) {
    // [VULN] eval with user-controlled template string
    eval("?>" . $template_str . "<?php ");
}

function calculate($expression) {
    // [VULN] eval of user-supplied math expression
    $result = eval("return " . $_GET['expr'] . ";");
    return $result;
}

// ─── WEAK CRYPTO ──────────────────────────────────────────────────────────────
function hash_password($password) {
    // [VULN] MD5 without salt for password hashing
    return md5($password);
}

function generate_token() {
    // [VULN] rand() for security token — predictable
    $token = rand(1000000, 9999999);
    return md5($token);
}

function generate_csrf_token() {
    // [VULN] mt_rand for CSRF token — not cryptographically secure
    return md5(mt_rand());
}

function encrypt_data($data) {
    // [VULN] Hard-coded key
    $key = "my_encryption_key_1234";
    // [VULN] Using deprecated mcrypt with ECB mode
    // return mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_ECB);
    return base64_encode($data);  // not actually encrypted at all
}

// ─── INSECURE REDIRECT ────────────────────────────────────────────────────────
function redirect_after_login() {
    // [VULN] Open redirect — user controls destination
    $next = $_GET['next'] ?? '/dashboard';
    header("Location: " . $next);
    exit;
}

// ─── XML PARSING — XXE ────────────────────────────────────────────────────────
function parse_user_xml($xml_string) {
    // [VULN] XXE via libxml external entities
    $dom = new DOMDocument();
    $dom->loadXML($xml_string, LIBXML_NOENT | LIBXML_DTDLOAD);
    return $dom;
}

// ─── LOGGING ──────────────────────────────────────────────────────────────────
function log_action($action) {
    // [VULN] Log injection — newlines in $action can spoof log entries
    $line = date('Y-m-d H:i:s') . " | " . $_SERVER['REMOTE_ADDR'] . " | " . $action . "\n";
    file_put_contents("logs/app.log", $line, FILE_APPEND);
}
