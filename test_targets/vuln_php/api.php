<?php
/**
 * api.php — Vulnerable REST-like API endpoint
 * Vulnerabilities: SSRF, XXE, SQLi, hard-coded keys, missing auth
 */

header('Content-Type: application/json');

// [VULN] Hard-coded API keys
$SENDGRID_KEY = "SG.FAKEKEY123456789ABCDEFGHIJKLMNO";
$AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
$AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

$action = $_GET['action'] ?? '';
$data   = json_decode(file_get_contents('php://input'), true) ?? [];

switch ($action) {

    // ── SSRF ──────────────────────────────────────────────────────────────────
    case 'fetch_url':
        $url = $_GET['url'] ?? '';
        // [VULN] SSRF — fetches any user-specified URL, including internal services
        $response = file_get_contents($url);
        echo json_encode(['data' => $response]);
        break;

    // ── XXE ───────────────────────────────────────────────────────────────────
    case 'parse_xml':
        $xml_data = $_POST['xml'] ?? '';
        // [VULN] XXE — external entities enabled (default in older PHP)
        $dom = new DOMDocument();
        $dom->loadXML($xml_data, LIBXML_NOENT | LIBXML_DTDLOAD);
        $root = $dom->documentElement;
        echo json_encode(['tag' => $root->tagName]);
        break;

    // ── SQLi via API param ────────────────────────────────────────────────────
    case 'get_user':
        $user_id = $_GET['id'] ?? '1';
        // [VULN] SQL Injection — integer param not cast
        $sql = "SELECT id, username, email FROM users WHERE id = " . $user_id;
        // $result = $db->query($sql);
        echo json_encode(['query' => $sql]);
        break;

    // ── Insecure Direct Object Reference (IDOR) ───────────────────────────────
    case 'get_order':
        $order_id = $_GET['order_id'] ?? '';
        // [VULN] IDOR — no ownership check, any user can read any order
        $sql = "SELECT * FROM orders WHERE id = '" . $order_id . "'";
        // $order = $db->query($sql)->fetch();
        echo json_encode(['order_id' => $order_id]);
        break;

    // ── Command Injection via API ─────────────────────────────────────────────
    case 'ping':
        $host = $data['host'] ?? 'localhost';
        // [VULN] Command injection in API endpoint
        $result = shell_exec("ping -c 1 " . $host . " 2>&1");
        echo json_encode(['result' => $result]);
        break;

    default:
        echo json_encode(['error' => 'unknown action']);
        break;
}
