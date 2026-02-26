<?php
/**
 * config.php — Application Configuration
 * Vulnerabilities: exposed secrets, debug flags, weak crypto config
 */

// ─── DATABASE ─────────────────────────────────────────────────────────────────
define('DB_HOST', '127.0.0.1');
define('DB_PORT', 3306);
define('DB_USER', 'vulnshop_user');
define('DB_PASS', 'P@ssw0rd_DB_2023');    // [VULN] hard-coded DB password
define('DB_NAME', 'vulnshop_prod');

// ─── APPLICATION ──────────────────────────────────────────────────────────────
define('APP_DEBUG', True);                 // [VULN] debug mode on
define('APP_ENV', 'production');           // claims production but debug is on
define('APP_KEY', 'base64:abc123def456'); // [VULN] hard-coded app encryption key

// ─── EXTERNAL SERVICES ────────────────────────────────────────────────────────
$config = [
    // [VULN] Hard-coded third-party API credentials
    'stripe_secret'      => 'sk_live_abcdef1234567890FAKE',
    'stripe_publishable' => 'pk_live_abcdef1234567890FAKE',
    'mailgun_api_key'    => 'key-abcdef1234567890abcdef1234567890',
    'twilio_auth_token'  => 'TWILIO-EXAMPLE-SID-NOT-REAL-00000000',
    'google_api_key'     => 'AIza-EXAMPLE-KEY-NOT-REAL-0000000000',

    // [VULN] Hard-coded encryption key used for data at rest
    'encryption_key'     => 'aes256_key_hardcoded_do_not_use_me',

    // [VULN] Hard-coded salt (fixed salt defeats the purpose)
    'password_salt'      => 'static_salt_1234',

    // ─── Crypto config ────────────────────────────────────────────────────────
    // [VULN] SSL verification disabled for outbound requests
    'verify_ssl'         => false,

    // [VULN] ECB mode specified
    'cipher'             => 'AES/ECB',

    // [VULN] Weak TLS version allowed
    'min_tls_version'    => 'TLSv1.0',
];

// ─── SMTP ─────────────────────────────────────────────────────────────────────
define('SMTP_HOST',     'smtp.example.com');
define('SMTP_USER',     'noreply@example.com');
define('SMTP_PASSWORD', 'smtp_pass_EXPOSED');   // [VULN] hard-coded SMTP password
define('SMTP_PORT',     587);

// ─── SESSION ──────────────────────────────────────────────────────────────────
// [VULN] Session cookie without Secure/HttpOnly
ini_set('session.cookie_httponly', 0);
ini_set('session.cookie_secure',   0);
ini_set('session.use_strict_mode', 0);
