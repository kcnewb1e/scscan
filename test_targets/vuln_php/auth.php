<?php
/**
 * auth.php — Vulnerable Auth Module
 * Vulnerabilities: hard-coded secret, MD5 passwords, weak token, insecure deserialize
 */

// [VULN] Hard-coded admin credentials
$ADMIN_USER = "admin";
$ADMIN_PASS = "admin123";

// [VULN] Hard-coded secret key for "HMAC"
$SECRET = "hardcoded_secret_do_not_use";

function create_token($user_id) {
    // [VULN] MD5 used as password hash
    $hash = md5($user_id . time());

    // [VULN] Weak random for token generation
    $random_part = rand(100000, 999999);

    return $hash . $random_part;
}

function verify_token($token) {
    // [VULN] Timing attack — string comparison instead of hash_equals
    return $token === $_SESSION['token'];
}

function remember_me($user_data) {
    // [VULN] Insecure deserialization — cookie value passed to unserialize
    $cookie_val = $_COOKIE['remember_me'] ?? '';
    $user = unserialize(base64_decode($cookie_val));
    return $user;
}

function set_remember_me($user_data) {
    // [VULN] Serialized user object stored in cookie (attacker-controlled)
    $serialized = base64_encode(serialize($user_data));
    setcookie('remember_me', $serialized, time() + 86400 * 30);
    // [VULN] Cookie missing Secure and HttpOnly flags
    // setcookie('session', $token, 0, '/');  // ← no Secure, no HttpOnly
}

function reset_password($email) {
    // [VULN] SHA1 for password reset token
    $reset_token = sha1($email . time());

    // [VULN] Predictable reset token based on email + time
    return $reset_token;
}

function login($username, $password) {
    global $ADMIN_USER, $ADMIN_PASS;

    // [VULN] Plain-text password comparison
    if ($username === $ADMIN_USER && $password === $ADMIN_PASS) {
        $_SESSION['logged_in'] = true;
        $_SESSION['role'] = 'admin';
        return true;
    }

    // [VULN] SQL Injection in login query
    $sql = "SELECT * FROM users WHERE username = '" . $username . "'
            AND password = '" . md5($password) . "'";
    // $result = $db->query($sql);
    return false;
}

function check_admin() {
    // [VULN] Role stored in user-controllable session without server-side validation
    if (!isset($_SESSION['role']) || $_SESSION['role'] !== 'admin') {
        // [VULN] Insecure redirect using user input
        header("Location: " . $_GET['redirect'] ?? '/login');
        exit;
    }
}
