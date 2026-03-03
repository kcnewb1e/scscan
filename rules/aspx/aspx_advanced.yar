/*
  YARA Rules — ASP / ASPX Advanced Security Findings
  Tool   : SCscan
  Author : Kcnewbie
  Scope  : .asp, .aspx, .ascx, .cshtml, .cs, .vbhtml, .master, web.config
  Updated: 2026-02

  Categories covered (gap-fill from aspx_security.yar + exploitdb_asp.yar):
    SSRF              — WebClient/HttpClient with user-controlled URL
    XXE               — XmlDocument/XmlReader with DTD processing enabled
    Header Injection  — Response.AddHeader/AppendHeader with user input
    Cookie Security   — missing Secure / HttpOnly / SameSite flags
    Session Issues    — fixation, timeout misconfiguration
    Reflection Abuse  — Type.GetType / Activator.CreateInstance with user input
    EF Raw SQL        — ExecuteSqlRaw / ExecuteSqlCommand with concatenation
    CSRF              — controller actions missing [ValidateAntiForgeryToken]
    JWT Issues        — hardcoded signing key, algorithm confusion
    Insecure TLS/SSL  — SSLv3 / TLS 1.0 / certificate validation disabled
    Log Injection     — unsanitized user input written to logs
    Security Headers  — X-Frame-Options / HSTS / CSP absent
    Info Disclosure   — stack trace / connection string in response
    EDB SQLi Extended — boolean blind, stacked queries, OPENROWSET, admin recon
*/

// ─────────────────────────────────────────────────────────────
// SSRF — SERVER-SIDE REQUEST FORGERY
// ─────────────────────────────────────────────────────────────

rule ASPX_SSRF_WebClient_UserInput
{
    meta:
        id          = "aspx-ssrf-001"
        name        = "SSRF via WebClient/HttpClient with User-Controlled URL"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "ssrf"
        language    = "aspx"
        description = "WebClient.DownloadString/UploadData or HttpClient.GetAsync called with URL from user input — enables SSRF to internal services."
        remediation = "Validate URL against allowlist of trusted hosts/schemes. Block RFC-1918 ranges. Use dedicated HTTP proxy."
        cwe         = "CWE-918"
        owasp       = "A10:2021"

    strings:
        $client1 = "new WebClient()"           nocase
        $client2 = "new HttpClient()"          nocase
        $client3 = "WebRequest.Create("        nocase
        $client4 = "HttpWebRequest"            nocase
        $method1 = ".DownloadString("          nocase
        $method2 = ".DownloadData("            nocase
        $method3 = ".UploadString("            nocase
        $method4 = ".GetAsync("                nocase
        $method5 = ".PostAsync("               nocase
        $method6 = ".GetStringAsync("          nocase
        $src1    = "Request.QueryString"       nocase
        $src2    = "Request.Form"              nocase
        $src3    = /Request\[/                 nocase
        $src4    = "Request.Params"            nocase

    condition:
        (any of ($client*)) and (any of ($method*)) and (any of ($src*))
}

rule ASPX_SSRF_DNS_Rebind
{
    meta:
        id          = "aspx-ssrf-002"
        name        = "SSRF — Potential DNS Rebinding or Localhost Bypass"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "ssrf"
        language    = "aspx"
        description = "URL constructed from user input contains references to localhost, 127.0.0.1, or internal RFC-1918 ranges — classic SSRF bypass targets."
        remediation = "Resolve hostname before connecting; block 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 ranges."
        cwe         = "CWE-918"

    strings:
        $ip1   = "127.0.0.1"
        $ip2   = "localhost"
        $ip3   = /192\.168\.\d{1,3}\.\d{1,3}/
        $ip4   = /10\.\d{1,3}\.\d{1,3}\.\d{1,3}/
        $ip5   = /169\.254\./
        $src1  = "Request.QueryString" nocase
        $src2  = "Request.Form"        nocase
        $fetch1 = "WebClient"          nocase
        $fetch2 = "HttpClient"         nocase
        $fetch3 = "WebRequest"         nocase

    condition:
        (any of ($ip*)) and (any of ($src*)) and (any of ($fetch*))
}

// ─────────────────────────────────────────────────────────────
// XXE — XML EXTERNAL ENTITY
// ─────────────────────────────────────────────────────────────

rule ASPX_XXE_XmlDocument_Unsafe
{
    meta:
        id          = "aspx-xxe-001"
        name        = "XXE — XmlDocument with DTD Processing Enabled"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "xxe"
        language    = "aspx"
        description = "XmlDocument or XmlTextReader used without disabling DTD processing (XmlResolver=null, ProhibitDtd=true). Allows reading local files via file:// or blind XXE via out-of-band."
        remediation = "Set XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null."
        cwe         = "CWE-611"
        owasp       = "A05:2021"

    strings:
        $xml1 = "new XmlDocument()"       nocase
        $xml2 = "XmlTextReader("          nocase
        $xml3 = "XmlReader.Create("       nocase
        $xml4 = "new XPathDocument("      nocase
        $safe1 = "DtdProcessing.Prohibit" nocase
        $safe2 = "XmlResolver = null"     nocase
        $safe3 = "ProhibitDtd = true"     nocase

    condition:
        (any of ($xml*)) and not (any of ($safe*))
}

rule ASPX_XXE_XmlResolver_Enabled
{
    meta:
        id          = "aspx-xxe-002"
        name        = "XXE — XmlUrlResolver Explicitly Enabled"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "xxe"
        language    = "aspx"
        description = "XmlUrlResolver assigned to XmlDocument.XmlResolver enables external entity resolution — SSRF and local file disclosure via XXE."
        remediation = "Always set XmlResolver = null. Use XmlReaderSettings with DtdProcessing.Prohibit."
        cwe         = "CWE-611"

    strings:
        $r1 = "new XmlUrlResolver()" nocase
        $r2 = ".XmlResolver = new"   nocase

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────
// HEADER INJECTION
// ─────────────────────────────────────────────────────────────

rule ASPX_HeaderInjection_AddHeader
{
    meta:
        id          = "aspx-hinjection-001"
        name        = "HTTP Header Injection via Response.AddHeader with User Input"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "injection"
        language    = "aspx"
        description = "Response.AddHeader or AppendHeader called with user-controlled value — allows injecting arbitrary HTTP headers including Set-Cookie, enabling session fixation or cache poisoning."
        remediation = "Strip CR (\\r) and LF (\\n) from all values before setting headers. Use strict allowlist."
        cwe         = "CWE-113"

    strings:
        $h1   = "Response.AddHeader("    nocase
        $h2   = "Response.AppendHeader(" nocase
        $src1 = "Request.QueryString"    nocase
        $src2 = "Request.Form"           nocase
        $src3 = /Request\[/              nocase

    condition:
        (any of ($h*)) and (any of ($src*))
}

// ─────────────────────────────────────────────────────────────
// COOKIE SECURITY
// ─────────────────────────────────────────────────────────────

rule ASPX_Cookie_MissingSecureFlag
{
    meta:
        id          = "aspx-cookie-001"
        name        = "Cookie Created Without Secure Flag"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "misconfig"
        language    = "aspx"
        description = "HttpCookie created but Secure property not set to true — cookie transmitted over HTTP, exposed to network sniffing."
        remediation = "Set cookie.Secure = true. Also enforce HTTPS via HSTS."
        cwe         = "CWE-614"
        owasp       = "A05:2021"

    strings:
        $new_cookie = "new HttpCookie("    nocase
        $secure     = ".Secure = true"    nocase
        $httponly   = ".HttpOnly = true"  nocase

    condition:
        $new_cookie and not ($secure or $httponly)
}

rule ASPX_Cookie_SensitiveNotHttpOnly
{
    meta:
        id          = "aspx-cookie-002"
        name        = "Session/Auth Cookie Without HttpOnly Flag"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "misconfig"
        language    = "aspx"
        description = "Cookie named 'session', 'auth', or 'token' does not set HttpOnly=true — accessible via JavaScript, enabling XSS-based session theft."
        remediation = "Set HttpOnly=true on all authentication cookies. Use <httpCookies httpOnlyCookies='true'> globally in web.config."
        cwe         = "CWE-1004"

    strings:
        $name1 = /new HttpCookie\s*\(\s*"(session|auth|token|userid|user_id|sessionid)"/i
        $name2 = /Response\.Cookies\[["'](session|auth|token|userid|sessionid)["']\]/i
        $honly  = ".HttpOnly = true" nocase

    condition:
        (any of ($name*)) and not $honly
}

rule ASPX_Cookie_Config_NoHttpOnly
{
    meta:
        id          = "aspx-cookie-003"
        name        = "web.config — httpOnlyCookies Not Enabled"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "misconfig"
        language    = "aspx"
        description = "httpCookies element present but httpOnlyCookies=false — cookies lack HttpOnly protection globally."
        remediation = "Set <httpCookies httpOnlyCookies='true' requireSSL='true' sameSite='Strict'/> in system.web."
        cwe         = "CWE-1004"

    strings:
        $cfg = /httpOnlyCookies\s*=\s*["']false["']/ nocase

    condition:
        $cfg
}

// ─────────────────────────────────────────────────────────────
// SESSION ISSUES
// ─────────────────────────────────────────────────────────────

rule ASPX_Session_Fixation
{
    meta:
        id          = "aspx-session-001"
        name        = "Session Fixation — Session ID from User Input"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "auth"
        language    = "aspx"
        description = "Session ID accepted from query string or cookie without regeneration after authentication — allows session fixation attacks."
        remediation = "Regenerate session ID after login: Session.Abandon() + new cookie. Never accept session ID from URL parameters."
        cwe         = "CWE-384"

    strings:
        $qid1 = /Session\s*\[\s*"SessionID"\s*\]\s*=\s*Request\./  nocase
        $qid2 = /ASP\.NET_SessionId.*Request\.(QueryString|Form)/   nocase
        $qid3 = /sessionid\s*=\s*Request\.(QueryString|Form|Params)/ nocase

    condition:
        any of them
}

rule ASPX_Session_LongTimeout
{
    meta:
        id          = "aspx-session-002"
        name        = "Session Timeout Set Excessively Long (> 60 min)"
        severity    = "LOW"
        confidence  = "MEDIUM"
        category    = "misconfig"
        language    = "aspx"
        description = "Session timeout configured > 60 minutes increases window for session hijacking."
        remediation = "Set sessionState timeout to 20-30 minutes for sensitive applications."
        cwe         = "CWE-613"

    strings:
        $t1 = /Session\.Timeout\s*=\s*(6[1-9]|[7-9]\d|\d{3,})/
        $t2 = /timeout\s*=\s*"(6[1-9]|[7-9]\d|\d{3,})"/ nocase

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────
// UNSAFE REFLECTION
// ─────────────────────────────────────────────────────────────

rule ASPX_Reflection_TypeGetType_UserInput
{
    meta:
        id          = "aspx-reflect-001"
        name        = "Unsafe Reflection — Type.GetType with User-Controlled Input"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "injection"
        language    = "aspx"
        description = "Type.GetType() or Assembly.Load() called with user-controlled string — allows loading arbitrary types or assemblies, potential RCE."
        remediation = "Never use user input to select types. Use a strict allowlist of permitted type names."
        cwe         = "CWE-470"

    strings:
        $r1   = "Type.GetType("          nocase
        $r2   = "Assembly.Load("         nocase
        $r3   = "Assembly.LoadFrom("     nocase
        $r4   = "Assembly.LoadFile("     nocase
        $r5   = "Activator.CreateInstance(" nocase
        $src1 = "Request.QueryString"    nocase
        $src2 = "Request.Form"           nocase
        $src3 = /Request\[/              nocase

    condition:
        (any of ($r*)) and (any of ($src*))
}

rule ASPX_Reflection_DynamicInvoke
{
    meta:
        id          = "aspx-reflect-002"
        name        = "Dynamic Method Invocation — Potential Reflection Abuse"
        severity    = "MEDIUM"
        confidence  = "MEDIUM"
        category    = "injection"
        language    = "aspx"
        description = "GetMethod/InvokeMethod used with user-supplied method names — allows invoking arbitrary methods via reflection."
        remediation = "Use allowlist for method names. Avoid dynamic invocation from user input entirely."
        cwe         = "CWE-470"

    strings:
        $m1   = ".GetMethod("    nocase
        $m2   = ".InvokeMember(" nocase
        $m3   = ".Invoke("       nocase
        $src1 = "Request."       nocase

    condition:
        (any of ($m*)) and $src1
}

// ─────────────────────────────────────────────────────────────
// ENTITY FRAMEWORK RAW SQL
// ─────────────────────────────────────────────────────────────

rule ASPX_EF_RawSQL_Injection
{
    meta:
        id          = "aspx-ef-001"
        name        = "Entity Framework Raw SQL with String Concatenation"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "injection"
        language    = "aspx"
        description = "ExecuteSqlRaw/ExecuteSqlCommand/SqlQuery called with concatenated user input bypasses EF parameterization — direct SQL injection."
        remediation = "Use ExecuteSqlInterpolated($\"...\") or FromSqlRaw with explicit SqlParameter objects. Never concatenate user input."
        cwe         = "CWE-89"
        owasp       = "A03:2021"

    strings:
        $ef1   = "ExecuteSqlRaw("         nocase
        $ef2   = "ExecuteSqlCommand("     nocase
        $ef3   = ".SqlQuery("             nocase
        $ef4   = "FromSqlRaw("            nocase
        $ef5   = "Database.ExecuteSql("   nocase
        $src1  = "Request.QueryString"    nocase
        $src2  = "Request.Form"           nocase
        $src3  = /Request\[/              nocase
        $cat   = /[+"]\s*\+\s*(Request|userInput|input|param)/ nocase

    condition:
        (any of ($ef*)) and (any of ($src*) or $cat)
}

rule ASPX_EF_SqlInterpolated_Unsafe
{
    meta:
        id          = "aspx-ef-002"
        name        = "Entity Framework — FromSqlRaw with Format String (Not Interpolated)"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "injection"
        language    = "aspx"
        description = "FromSqlRaw/ExecuteSqlRaw used with string.Format() instead of ExecuteSqlInterpolated — loses parameterization safety."
        remediation = "Use FromSqlInterpolated or ExecuteSqlInterpolated instead, which auto-parameterize {placeholders}."
        cwe         = "CWE-89"

    strings:
        $ef1 = "FromSqlRaw("         nocase
        $ef2 = "ExecuteSqlRaw("      nocase
        $fmt = "string.Format("      nocase

    condition:
        (any of ($ef*)) and $fmt
}

// ─────────────────────────────────────────────────────────────
// CSRF — MISSING ANTI-FORGERY TOKEN
// ─────────────────────────────────────────────────────────────

rule ASPX_CSRF_MissingValidateAntiForgery
{
    meta:
        id          = "aspx-csrf-001"
        name        = "CSRF — [HttpPost] Action Without [ValidateAntiForgeryToken]"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "auth"
        language    = "aspx"
        description = "Controller action decorated with [HttpPost] but lacks [ValidateAntiForgeryToken] — vulnerable to cross-site request forgery."
        remediation = "Add [ValidateAntiForgeryToken] to all [HttpPost] actions. Use @Html.AntiForgeryToken() in corresponding views."
        cwe         = "CWE-352"
        owasp       = "A01:2021"

    strings:
        $post  = "[HttpPost]"                nocase
        $csrf  = "[ValidateAntiForgeryToken]" nocase
        $igaf  = "[IgnoreAntiforgeryToken]"   nocase

    condition:
        $post and not ($csrf or $igaf)
}

rule ASPX_CSRF_MissingTokenInForm
{
    meta:
        id          = "aspx-csrf-002"
        name        = "CSRF — HTML Form Submits Without AntiForgeryToken Helper"
        severity    = "MEDIUM"
        confidence  = "MEDIUM"
        category    = "auth"
        language    = "aspx"
        description = "HTML <form method='post'> in Razor view without @Html.AntiForgeryToken() or asp-antiforgery tag helper."
        remediation = "Add @Html.AntiForgeryToken() inside every POST form, or use <form asp-antiforgery='true'>."
        cwe         = "CWE-352"

    strings:
        $form    = /\<form[^>]*method\s*=\s*["']post["']/        nocase
        $token1  = "Html.AntiForgeryToken()"                     nocase
        $token2  = "asp-antiforgery"                             nocase
        $token3  = "__RequestVerificationToken"                  nocase

    condition:
        $form and not (any of ($token*))
}

// ─────────────────────────────────────────────────────────────
// JWT ISSUES
// ─────────────────────────────────────────────────────────────

rule ASPX_JWT_HardcodedSecret
{
    meta:
        id          = "aspx-jwt-001"
        name        = "JWT — Hardcoded Signing Secret"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "crypto"
        language    = "aspx"
        description = "JWT signing key hardcoded as string literal — attacker with source access can forge any token."
        remediation = "Load JWT secret from environment variable or Azure Key Vault at runtime."
        cwe         = "CWE-321"
        owasp       = "A02:2021"

    strings:
        $jk1 = /JwtSecurityToken[^)]*key\s*=\s*["'][^"']{8,}["']/ nocase
        $jk2 = /SigningCredentials\s*\(\s*new\s+SymmetricSecurityKey\s*\(\s*Encoding\.[^)]+\.[^(]+\(\s*["'][^"']{8,}["']/ nocase
        $jk3 = /IssuerSigningKey\s*=\s*new\s+SymmetricSecurityKey\s*\([^)]*["'][^"']{8,}["']/ nocase
        $jk4 = /secretKey\s*=\s*["'][^"']{8,}["']/ nocase
        $jk5 = /jwtSecret\s*=\s*["'][^"']{8,}["']/ nocase

    condition:
        any of them
}

rule ASPX_JWT_NoneAlgorithm
{
    meta:
        id          = "aspx-jwt-002"
        name        = "JWT — Algorithm 'none' Accepted (Signature Bypass)"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "auth"
        language    = "aspx"
        description = "SecurityAlgorithms.None or explicit \"none\" algorithm in JWT validation allows unsigned tokens — complete auth bypass."
        remediation = "Explicitly set ValidAlgorithms in TokenValidationParameters to HS256/RS256 only. Never accept 'none'."
        cwe         = "CWE-347"

    strings:
        $a1 = "SecurityAlgorithms.None"   nocase
        $a2 = "\"alg\":\"none\""          nocase
        $a3 = "'alg':'none'"              nocase
        $a4 = /ValidAlgorithms\s*=\s*null/ nocase

    condition:
        any of them
}

rule ASPX_JWT_ValidateLifetimeFalse
{
    meta:
        id          = "aspx-jwt-003"
        name        = "JWT — Token Lifetime Validation Disabled"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "auth"
        language    = "aspx"
        description = "ValidateLifetime=false in TokenValidationParameters — expired tokens are accepted indefinitely."
        remediation = "Always set ValidateLifetime=true and use short-lived tokens with refresh token pattern."
        cwe         = "CWE-613"

    strings:
        $vl = /ValidateLifetime\s*=\s*false/ nocase

    condition:
        $vl
}

// ─────────────────────────────────────────────────────────────
// INSECURE TLS / SSL
// ─────────────────────────────────────────────────────────────

rule ASPX_TLS_WeakProtocol
{
    meta:
        id          = "aspx-tls-001"
        name        = "Insecure TLS Protocol — SSLv3 / TLS 1.0 / TLS 1.1 Enabled"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "crypto"
        language    = "aspx"
        description = "ServicePointManager.SecurityProtocol set to Ssl3, Tls, or Tls11 — vulnerable to POODLE, BEAST, and other downgrade attacks."
        remediation = "Use only SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13."
        cwe         = "CWE-326"
        owasp       = "A02:2021"

    strings:
        $p1 = "SecurityProtocolType.Ssl3"  nocase
        $p2 = "SecurityProtocol.Ssl3"      nocase
        $p3 = /SecurityProtocol\s*=\s*SecurityProtocolType\.Tls[^1]/ nocase
        $p4 = /SecurityProtocol\s*=\s*SecurityProtocolType\.Tls11/   nocase
        $p5 = /SecurityProtocol\s*\|=\s*SecurityProtocolType\.Ssl3/  nocase

    condition:
        any of them
}

rule ASPX_TLS_CertValidationDisabled
{
    meta:
        id          = "aspx-tls-002"
        name        = "TLS Certificate Validation Disabled"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "crypto"
        language    = "aspx"
        description = "ServerCertificateValidationCallback always returns true — disables certificate validation, enabling MITM attacks."
        remediation = "Remove the callback override. Let .NET's default certificate chain validation handle TLS."
        cwe         = "CWE-295"
        owasp       = "A02:2021"

    strings:
        $cb1 = /ServerCertificateValidationCallback\s*=\s*[^;]*=>\s*true/ nocase
        $cb2 = /ServerCertificateValidationCallback\s*\+=\s*delegate[^}]*return\s+true/ nocase
        $cb3 = /ServicePointManager\.ServerCertificateValidationCallback\s*=\s*null/ nocase
        $cb4 = "return true; // ignore cert"  nocase
        $cb5 = "return true; //ignore SSL"    nocase

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────
// LOG INJECTION
// ─────────────────────────────────────────────────────────────

rule ASPX_LogInjection_UserInput
{
    meta:
        id          = "aspx-log-001"
        name        = "Log Injection — Unsanitized User Input Written to Log"
        severity    = "MEDIUM"
        confidence  = "MEDIUM"
        category    = "injection"
        language    = "aspx"
        description = "User-controlled input logged directly via log4net/NLog/Serilog without sanitization — enables log forging and potential log-based XSS in log viewers."
        remediation = "Sanitize log messages: strip newlines (\\r\\n) and encode special characters before logging."
        cwe         = "CWE-117"

    strings:
        $log1 = "log.Info("     nocase
        $log2 = "log.Warn("     nocase
        $log3 = "log.Error("    nocase
        $log4 = "log.Debug("    nocase
        $log5 = "Log.Information(" nocase
        $log6 = "Log.Warning("  nocase
        $log7 = "Log.Error("    nocase
        $log8 = "_logger.Log("  nocase
        $log9 = "logger.Log("   nocase
        $src1 = "Request.QueryString" nocase
        $src2 = "Request.Form"        nocase
        $src3 = /Request\[/           nocase

    condition:
        (any of ($log*)) and (any of ($src*))
}

// ─────────────────────────────────────────────────────────────
// MISSING SECURITY HEADERS
// ─────────────────────────────────────────────────────────────

rule ASPX_Headers_MissingHSTS
{
    meta:
        id          = "aspx-headers-001"
        name        = "Missing HSTS Header Configuration"
        severity    = "MEDIUM"
        confidence  = "LOW"
        category    = "misconfig"
        language    = "aspx"
        description = "No Strict-Transport-Security header configured in web.config customHeaders or middleware — clients may connect over HTTP."
        remediation = "Add <add name='Strict-Transport-Security' value='max-age=31536000; includeSubDomains'/> to customHeaders in web.config."
        cwe         = "CWE-319"

    strings:
        $chdr  = "<customHeaders>"              nocase
        $hsts  = "Strict-Transport-Security"    nocase
        $hsts2 = "UseHsts("                     nocase

    condition:
        $chdr and not ($hsts or $hsts2)
}

rule ASPX_Headers_MissingCSP
{
    meta:
        id          = "aspx-headers-002"
        name        = "Missing Content-Security-Policy Header"
        severity    = "MEDIUM"
        confidence  = "LOW"
        category    = "misconfig"
        language    = "aspx"
        description = "customHeaders configured in web.config but Content-Security-Policy is absent — no XSS mitigation via CSP."
        remediation = "Add <add name='Content-Security-Policy' value='default-src \\'self\\'...'/> to customHeaders."
        cwe         = "CWE-693"

    strings:
        $chdr = "<customHeaders>" nocase
        $csp  = "Content-Security-Policy" nocase

    condition:
        $chdr and not $csp
}

rule ASPX_Headers_ClickjackingRisk
{
    meta:
        id          = "aspx-headers-003"
        name        = "Missing X-Frame-Options or frame-ancestors CSP"
        severity    = "MEDIUM"
        confidence  = "MEDIUM"
        category    = "misconfig"
        language    = "aspx"
        description = "customHeaders configured but X-Frame-Options is absent — pages may be embedded in iframes enabling clickjacking."
        remediation = "Add <add name='X-Frame-Options' value='SAMEORIGIN'/> or use CSP frame-ancestors directive."
        cwe         = "CWE-1021"

    strings:
        $chdr = "<customHeaders>"  nocase
        $xfo  = "X-Frame-Options"  nocase
        $fa   = "frame-ancestors"  nocase

    condition:
        $chdr and not ($xfo or $fa)
}

// ─────────────────────────────────────────────────────────────
// INFORMATION DISCLOSURE
// ─────────────────────────────────────────────────────────────

rule ASPX_InfoDisclose_StackTrace
{
    meta:
        id          = "aspx-info-001"
        name        = "Information Disclosure — Stack Trace Written to Response"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "info_disclosure"
        language    = "aspx"
        description = "Exception stack trace or full exception message written directly to HTTP response — leaks internal paths, class names, and logic."
        remediation = "Log exceptions server-side only. Return a generic error message to the client."
        cwe         = "CWE-209"
        owasp       = "A05:2021"

    strings:
        $w1   = "Response.Write("      nocase
        $w2   = "Response.Output.Write(" nocase
        $ex1  = ".StackTrace"          nocase
        $ex2  = ".ToString()"          nocase
        $ex3  = "ex.Message"           nocase
        $ex4  = "exception.Message"    nocase
        $ex5  = "e.StackTrace"         nocase

    condition:
        (any of ($w*)) and (any of ($ex*))
}

rule ASPX_InfoDisclose_ConnString_Response
{
    meta:
        id          = "aspx-info-002"
        name        = "Information Disclosure — Connection String Exposed in Response"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "info_disclosure"
        language    = "aspx"
        description = "Connection string read from config and written to HTTP response — exposes database credentials."
        remediation = "Never output connection strings. Log them only to secure server-side logs if debugging."
        cwe         = "CWE-209"

    strings:
        $cs1 = "ConfigurationManager.ConnectionStrings" nocase
        $cs2 = "connectionString"                      nocase
        $out1 = "Response.Write("                      nocase
        $out2 = "Response.Output.Write("               nocase
        $out3 = "Console.WriteLine("                   nocase

    condition:
        (any of ($cs*)) and (any of ($out*))
}

// ─────────────────────────────────────────────────────────────
// EDB EXTENDED — SQLi PATTERNS
// ─────────────────────────────────────────────────────────────

rule ASP_SQLi_BooleanBlind
{
    meta:
        edb_refs    = "EDB-10166, EDB-10169, EDB-17996, EDB-27925"
        id          = "aspx-sqli-edb-007"
        name        = "ASP SQL Injection — Boolean-Based Blind"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "injection"
        language    = "aspx"
        description = "AND/OR boolean conditions appended to parameter values for boolean-based blind SQL injection. Seen in ASP ActiveBids, ASP-Nuke, BizTalk SQLi exploits."
        remediation = "Use parameterized queries. Boolean blind SQLi only works against string-concatenated queries."
        cwe         = "CWE-89"

    strings:
        $b1 = /'\s*(AND|OR)\s+\d+\s*=\s*\d+/i
        $b2 = /'\s+AND\s+'\w+'\s*=\s*'\w+/i
        $b3 = /\d+\s*AND\s+\d+\s*=\s*\d+--/i
        $b4 = /AND\s+\(SELECT\s+\d+\s+FROM/i
        $b5 = /'\s*AND\s+SUBSTRING\s*\(/i
        $b6 = /'\s*AND\s+ASCII\s*\(/i

    condition:
        any of them
}

rule ASP_SQLi_StackedQueries
{
    meta:
        edb_refs    = "EDB-22639, EDB-3493, EDB-37003"
        id          = "aspx-sqli-edb-008"
        name        = "ASP SQL Injection — Stacked Queries"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "injection"
        language    = "aspx"
        description = "Semicolon-terminated statements used to stack SQL queries — allows DDL/DML execution (DROP, INSERT, UPDATE, EXEC) via SQLi."
        remediation = "Use parameterized queries. Restrict DB user privileges (deny DDL permissions)."
        cwe         = "CWE-89"

    strings:
        $s1 = /;\s*DROP\s+(TABLE|DATABASE)/i
        $s2 = /;\s*INSERT\s+INTO/i
        $s3 = /;\s*EXEC\s+(\w+|xp_)/i
        $s4 = /;\s*UPDATE\s+\w+\s+SET/i
        $s5 = /;\s*CREATE\s+(TABLE|USER|LOGIN)/i
        $s6 = /;\s*SHUTDOWN\s*--/i

    condition:
        any of them
}

rule ASP_SQLi_OPENROWSET_OOB
{
    meta:
        edb_refs    = "EDB-4810, EDB-5462, EDB-15030"
        id          = "aspx-sqli-edb-009"
        name        = "ASP SQL Injection — OPENROWSET Out-of-Band Data Exfiltration"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "injection"
        language    = "aspx"
        description = "OPENROWSET or OPENDATASOURCE used to exfiltrate data via UNC/SMB or remote MSSQL server. OOB channel for blind SQLi — seen in multiple ASP/MSSQL exploits."
        remediation = "Disable ad hoc distributed queries: sp_configure 'Ad Hoc Distributed Queries', 0. Use parameterized queries."
        cwe         = "CWE-89"

    strings:
        $o1 = "OPENROWSET("    nocase
        $o2 = "OPENDATASOURCE(" nocase
        $o3 = /OPENROWSET\s*\(\s*'SQLOLEDB'/i
        $o4 = /OPENROWSET\s*\(\s*'Microsoft\.Jet/i

    condition:
        any of them
}

rule ASP_AdminPanel_Exposure
{
    meta:
        edb_refs    = "EDB-32898, EDB-29271, EDB-33073"
        id          = "aspx-recon-001"
        name        = "Admin Panel — Unprotected Admin Path or Default Credential"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "auth"
        language    = "aspx"
        description = "Admin controller or page accessible without authorization check — or default admin credentials (admin/admin, admin/password) present. Matches ExploitDB patterns for ASP admin panel bypass."
        remediation = "Protect all admin routes with [Authorize(Roles='Admin')]. Change all default credentials."
        cwe         = "CWE-798"

    strings:
        $path1 = "/admin/login"       nocase
        $path2 = "/administrator"     nocase
        $path3 = "admin_login.asp"    nocase
        $path4 = "adminpanel.asp"     nocase
        $def1  = "\"admin\", \"admin\""   nocase
        $def2  = "\"admin\", \"password\"" nocase
        $def3  = "\"admin\", \"1234\""    nocase
        $def4  = "'admin','admin'"     nocase
        $noauth = /\[AllowAnonymous\][^\]]*\n[^\]]*Admin/ nocase

    condition:
        any of ($path*) or any of ($def*) or $noauth
}

rule ASP_Backup_Sensitive_Files
{
    meta:
        edb_refs    = "EDB-37223, EDB-7373, EDB-5850"
        id          = "aspx-recon-002"
        name        = "Sensitive File — Backup / Source / Config Accessible via Web"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "info_disclosure"
        language    = "aspx"
        description = "References to backup files (.bak, .old, .tmp), database dumps (.sql, .mdf), or configuration backups accessible within web root — common recon target to download source code."
        remediation = "Store backups outside web root. Configure IIS to block access to .bak, .sql, .mdf extensions."
        cwe         = "CWE-552"

    strings:
        $b1 = /["'][\w\/\\]+\.(bak|old|backup|orig|tmp)['"]/i
        $b2 = /["'][\w\/\\]+\.(sql|mdf|ldf)['"]/i
        $b3 = /["'][\w\/\\]+web\.config\.(bak|old|backup)['"]/i
        $b4 = /Response\.TransmitFile[^;]+\.(bak|sql|mdf|ldf)/i

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────
// EDB EXTENDED — SECOND-ORDER / STORED INJECTION
// ─────────────────────────────────────────────────────────────

rule ASP_SecondOrder_SQLi
{
    meta:
        edb_refs    = "EDB-29084, EDB-29077, EDB-25803"
        id          = "aspx-sqli-edb-010"
        name        = "Second-Order SQL Injection — Stored Input Used in SQL"
        severity    = "CRITICAL"
        confidence  = "MEDIUM"
        category    = "injection"
        language    = "aspx"
        description = "Data read from Session or database (potential stored user input) concatenated into SQL without parameterization — second-order injection."
        remediation = "Parameterize all queries regardless of data origin. Treat any stored user data as untrusted."
        cwe         = "CWE-89"

    strings:
        $src1  = /Session\[["']\w+["']\]/       nocase
        $src2  = /ViewState\[["']\w+["']\]/     nocase
        $src3  = /dr\[["']\w+["']\]\.ToString/  nocase
        $src4  = /reader\[["']\w+["']\]\.ToString/ nocase
        $sql1  = "SqlCommand("                  nocase
        $sql2  = "OleDbCommand("                nocase
        $cat   = /CommandText\s*[+]?=\s*"[^"]*\s*\+/ nocase

    condition:
        (any of ($src*)) and (any of ($sql*)) and $cat
}

rule ASP_StoredXSS_Database_Output
{
    meta:
        id          = "aspx-xss-edb-007"
        name        = "Stored XSS — Database Value Rendered Without Encoding"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "xss"
        language    = "aspx"
        description = "Value from DataReader or DataSet written via Response.Write or inline expression without HtmlEncode — stored XSS vector."
        remediation = "Always HtmlEncode values from DB before outputting. Use Razor <: :> syntax (auto-encodes)."
        cwe         = "CWE-79"

    strings:
        $db1  = /dr\[["']\w+["']\]/        nocase
        $db2  = /reader\[["']\w+["']\]/    nocase
        $db3  = /dt\.Rows\[\d+\]\[/        nocase
        $db4  = /ds\.Tables\[/             nocase
        $out1 = "Response.Write("          nocase
        $out2 = /<%\s*=\s*(dr|reader|dt|ds)\[/ nocase

    condition:
        (any of ($db*)) and (any of ($out*))
}
