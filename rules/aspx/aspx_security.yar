/*
  YARA Rules — ASP / ASPX Security Findings
  Tool   : SCscan
  Author : Kcnewbie
  Scope  : .asp, .aspx, .ascx, .cshtml, .cs, .vbhtml, .master
  Updated: 2026-02
*/

// ─────────────────────────────────────────────────────────────
// INJECTION
// ─────────────────────────────────────────────────────────────

rule ASPX_SQLi_Concatenation
{
    meta:
        id          = "aspx-sqli-001"
        name        = "SQL Injection via String Concatenation"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "injection"
        description = "SqlCommand/OleDbCommand built by concatenating Request.* user input — no parameterization."
        remediation = "Use cmd.Parameters.AddWithValue(). Never concatenate Request.* into SQL strings."
        cwe         = "CWE-89"
        owasp       = "A03:2021"

    strings:
        $cmd1 = "SqlCommand" nocase
        $cmd2 = "OleDbCommand" nocase
        $cmd3 = "OdbcCommand" nocase
        $src1 = "Request.QueryString" nocase
        $src2 = "Request.Form" nocase
        $src3 = "Request.Params" nocase
        $src4 = /Request\[["']?\w+["']?\]/ nocase
        $concat = /CommandText\s*[+]?=\s*"[^"]*\s*\+/ nocase

    condition:
        (any of ($cmd*)) and (any of ($src*)) and $concat
}

rule ASPX_SQLi_ExecuteReader_Concat
{
    meta:
        id          = "aspx-sqli-002"
        name        = "SQL Injection via ExecuteReader/Fill with Concatenated String"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "injection"
        description = "Execute* or Fill called with a SQL string that concatenates user input."
        remediation = "Parameterize all queries."
        cwe         = "CWE-89"

    strings:
        $exec1  = "ExecuteReader" nocase
        $exec2  = "ExecuteNonQuery" nocase
        $exec3  = "ExecuteScalar" nocase
        $exec4  = ".Fill(" nocase
        $src1   = "Request." nocase
        $concat = /["']\s*\+\s*(Request|Session|ViewState)/ nocase

    condition:
        (any of ($exec*)) and $src1 and $concat
}

rule ASPX_CommandInjection_ProcessStart
{
    meta:
        id          = "aspx-cmdi-001"
        name        = "OS Command Injection via Process.Start"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "injection"
        description = "Process.Start or ProcessStartInfo used with user-controlled input."
        remediation = "Use allowlist for command arguments; never concatenate Request.* into shell commands."
        cwe         = "CWE-78"
        owasp       = "A03:2021"

    strings:
        $proc1 = "Process.Start" nocase
        $proc2 = "ProcessStartInfo" nocase
        $src1  = "Request.QueryString" nocase
        $src2  = "Request.Form" nocase
        $src3  = /Request\[/ nocase

    condition:
        (any of ($proc*)) and (any of ($src*))
}

rule ASPX_LDAP_Injection
{
    meta:
        id          = "aspx-ldap-001"
        name        = "LDAP Injection via Unsanitized User Input"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "injection"
        description = "LDAP filter string built with user input without escaping LDAP special chars."
        remediation = "Escape input with SecurityElement.Escape() before embedding in LDAP filters."
        cwe         = "CWE-90"

    strings:
        $ldap1 = "DirectorySearcher" nocase
        $ldap2 = "DirectoryEntry" nocase
        $src1  = "Request." nocase
        $filter = /\.Filter\s*=/ nocase

    condition:
        (any of ($ldap*)) and $src1 and $filter
}

rule ASPX_XPath_Injection
{
    meta:
        id          = "aspx-xpath-001"
        name        = "XPath Injection via Unvalidated User Input"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "injection"
        description = "XPath expression is assembled with user-controlled data."
        remediation = "Use parameterized XPath via XPathNavigator variables; validate input."
        cwe         = "CWE-643"

    strings:
        $xpath1 = "SelectSingleNode" nocase
        $xpath2 = "SelectNodes" nocase
        $src1   = "Request." nocase
        $concat = /["']\s*\+\s*(Request|Session)/ nocase

    condition:
        (any of ($xpath*)) and $src1 and $concat
}

rule ASPX_OpenRedirect
{
    meta:
        id          = "aspx-redir-001"
        name        = "Open Redirect via Response.Redirect with User Input"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "injection"
        description = "Response.Redirect called with unvalidated URL from user input."
        remediation = "Validate redirect target against allowlist of trusted hosts."
        cwe         = "CWE-601"

    strings:
        $redir = "Response.Redirect(" nocase
        $src1  = "Request.QueryString" nocase
        $src2  = "Request.Form" nocase
        $src3  = /Request\[/ nocase

    condition:
        $redir and (any of ($src*))
}

// ─────────────────────────────────────────────────────────────
// CROSS-SITE SCRIPTING (XSS)
// ─────────────────────────────────────────────────────────────

rule ASPX_XSS_ResponseWrite
{
    meta:
        id          = "aspx-xss-001"
        name        = "Reflected XSS via Response.Write Without Encoding"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "xss"
        description = "Response.Write outputs user input without HtmlEncode — direct XSS."
        remediation = "Use Server.HtmlEncode() or AntiXSS before writing user input to response."
        cwe         = "CWE-79"
        owasp       = "A03:2021"

    strings:
        $write = "Response.Write(" nocase
        $src1  = "Request.QueryString" nocase
        $src2  = "Request.Form" nocase
        $src3  = "Request.Params" nocase
        $src4  = /Request\[/ nocase

    condition:
        $write and (any of ($src*))
}

rule ASPX_XSS_InlineExpression
{
    meta:
        id          = "aspx-xss-002"
        name        = "Inline Expression Outputs Unencoded Request Data"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "xss"
        description = "<%= Request[...] %> or <%= Request.QueryString %> directly renders user input."
        remediation = "Use <%: %> (auto-encoded) or explicitly call Server.HtmlEncode()."
        cwe         = "CWE-79"

    strings:
        $expr1 = /<%\s*=\s*Request\.QueryString/ nocase
        $expr2 = /<%\s*=\s*Request\.Form/ nocase
        $expr3 = /<%\s*=\s*Request\[/ nocase
        $expr4 = /<%\s*=\s*Session\[/ nocase

    condition:
        any of them
}

rule ASPX_XSS_ValidateRequestFalse
{
    meta:
        id          = "aspx-xss-003"
        name        = "ValidateRequest Disabled — XSS Filter Bypassed"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "xss"
        description = "ValidateRequest=\"false\" disables ASP.NET built-in XSS filter."
        remediation = "Remove ValidateRequest=false. Use AntiXSS for rich-text scenarios."
        cwe         = "CWE-693"
        owasp       = "A05:2021"

    strings:
        $vr = /ValidateRequest\s*=\s*["']false["']/ nocase

    condition:
        $vr
}

rule ASPX_XSS_HtmlRaw
{
    meta:
        id          = "aspx-xss-004"
        name        = "Html.Raw / MvcHtmlString — Unencoded Output"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "xss"
        description = "Html.Raw() or MvcHtmlString.Create() used with user-controlled data bypasses Razor encoding."
        remediation = "Do not pass user-controlled strings to Html.Raw(). Sanitize with AntiXSS first."
        cwe         = "CWE-79"

    strings:
        $raw1  = "Html.Raw(" nocase
        $raw2  = "MvcHtmlString.Create(" nocase
        $src1  = "Request." nocase
        $src2  = "ViewBag." nocase
        $src3  = /ViewData\[/ nocase

    condition:
        (any of ($raw*)) and (any of ($src*))
}

rule ASPX_XSS_InnerHtml
{
    meta:
        id          = "aspx-xss-005"
        name        = "InnerHtml Set with User Input — Potential XSS"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "xss"
        description = ".InnerHtml property assigned from user-controlled source without encoding."
        remediation = "Use InnerText (auto-encodes) or encode value before assignment."
        cwe         = "CWE-79"

    strings:
        $inner = /\.InnerHtml\s*=/ nocase
        $src1  = "Request." nocase
        $src2  = /Session\[/ nocase

    condition:
        $inner and (any of ($src*))
}

rule ASPX_XSS_ValidateInputFalse
{
    meta:
        id          = "aspx-xss-006"
        name        = "[ValidateInput(false)] — MVC Input Validation Bypassed"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "xss"
        description = "[ValidateInput(false)] attribute disables request validation on a controller action."
        remediation = "Remove attribute; use AntiXSS server-side sanitization for rich input."
        cwe         = "CWE-693"

    strings:
        $vi = /\[ValidateInput\s*\(\s*false\s*\)\]/ nocase

    condition:
        $vi
}

// ─────────────────────────────────────────────────────────────
// AUTHENTICATION / AUTHORIZATION
// ─────────────────────────────────────────────────────────────

rule ASPX_Auth_ViewStateMACDisabled
{
    meta:
        id          = "aspx-auth-001"
        name        = "ViewState MAC Validation Disabled"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "auth"
        description = "enableViewStateMac=false disables HMAC protection on ViewState, enabling tampering and potential RCE."
        remediation = "Remove enableViewStateMac=false. Use viewStateEncryptionMode=Always."
        cwe         = "CWE-345"

    strings:
        $mac = /enableViewStateMac\s*=\s*["']false["']/ nocase

    condition:
        $mac
}

rule ASPX_Auth_EventValidationDisabled
{
    meta:
        id          = "aspx-auth-002"
        name        = "Event Validation Disabled"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "auth"
        description = "enableEventValidation=false allows submission of unexpected values to event handlers."
        remediation = "Do not disable event validation. Update the third-party control if required."
        cwe         = "CWE-345"

    strings:
        $ev = /enableEventValidation\s*=\s*["']false["']/ nocase

    condition:
        $ev
}

rule ASPX_Auth_HardcodedCredential
{
    meta:
        id          = "aspx-auth-003"
        name        = "Hardcoded Credential or API Key"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "auth"
        description = "Password, API key, or secret hardcoded in source code."
        remediation = "Move secrets to environment variables or Azure Key Vault."
        cwe         = "CWE-798"
        owasp       = "A02:2021"

    strings:
        $cred1 = /password\s*=\s*["'][^"']{4,}["']/ nocase
        $cred2 = /passwd\s*=\s*["'][^"']{4,}["']/ nocase
        $cred3 = /secret\s*=\s*["'][^"']{4,}["']/ nocase
        $cred4 = /apikey\s*=\s*["'][^"']{4,}["']/ nocase
        $cred5 = /api_key\s*=\s*["'][^"']{4,}["']/ nocase
        $cred6 = /connectionstring\s*=\s*"(Server|Data Source|Initial Catalog|Provider|User Id|Password)=[^"]{4,}"/ nocase

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────
// MISCONFIGURATION
// ─────────────────────────────────────────────────────────────

rule ASPX_Config_DebugEnabled
{
    meta:
        id          = "aspx-cfg-001"
        name        = "Debug Mode Enabled in web.config"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "misconfig"
        description = "compilation debug=true leaks stack traces, source paths in production."
        remediation = "Set debug=false and use retail=true in <deployment> element."
        cwe         = "CWE-489"
        owasp       = "A05:2021"

    strings:
        $debug = /<compilation[^>]*debug\s*=\s*["']true["']/ nocase

    condition:
        $debug
}

rule ASPX_Config_CustomErrorsOff
{
    meta:
        id          = "aspx-cfg-002"
        name        = "Custom Errors Disabled — Detailed Errors Exposed"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "misconfig"
        description = "customErrors mode=Off exposes stack traces and connection strings to remote clients."
        remediation = "Use customErrors mode=RemoteOnly with a generic error page."
        cwe         = "CWE-209"

    strings:
        $ce = /<customErrors[^>]*mode\s*=\s*["']Off["']/ nocase

    condition:
        $ce
}

rule ASPX_Config_TraceEnabled
{
    meta:
        id          = "aspx-cfg-003"
        name        = "ASP.NET Trace Enabled"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "misconfig"
        description = "trace enabled=true exposes request/session/server variables via trace.axd."
        remediation = "Set trace enabled=false in web.config before deployment."
        cwe         = "CWE-215"

    strings:
        $t1 = /<trace\s[^>]*enabled\s*=\s*["']true["']/ nocase
        $t2 = /Trace\s*=\s*["']true["']/ nocase

    condition:
        any of them
}

rule ASPX_Config_ViewStateEncryptionNever
{
    meta:
        id          = "aspx-cfg-004"
        name        = "ViewState Encryption Set to Never"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "misconfig"
        description = "viewStateEncryptionMode=Never leaves ViewState data readable by clients."
        remediation = "Set viewStateEncryptionMode=Always."
        cwe         = "CWE-312"

    strings:
        $ve = /viewStateEncryptionMode\s*=\s*["']Never["']/ nocase

    condition:
        $ve
}

// ─────────────────────────────────────────────────────────────
// CRYPTOGRAPHY
// ─────────────────────────────────────────────────────────────

rule ASPX_Crypto_WeakHash
{
    meta:
        id          = "aspx-crypto-001"
        name        = "Weak Hash Algorithm — MD5 or SHA1"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "crypto"
        description = "MD5 or SHA1 used for hashing — both are cryptographically broken."
        remediation = "Replace with SHA256/SHA512. Use BCrypt/PBKDF2/Argon2 for passwords."
        cwe         = "CWE-327"
        owasp       = "A02:2021"

    strings:
        $md5a = "MD5CryptoServiceProvider" nocase
        $md5b = "MD5.Create()" nocase
        $sha1a = "SHA1CryptoServiceProvider" nocase
        $sha1b = "SHA1.Create()" nocase
        $sha1c = "new SHA1Managed" nocase

    condition:
        any of them
}

rule ASPX_Crypto_WeakCipher
{
    meta:
        id          = "aspx-crypto-002"
        name        = "Weak Symmetric Cipher — DES / RC2 / TripleDES"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "crypto"
        description = "DES, RC2, or TripleDES cipher used — brute-forceable or SWEET32 vulnerable."
        remediation = "Replace with AES-256 using AesManaged or AesCryptoServiceProvider."
        cwe         = "CWE-327"

    strings:
        $des1 = "DESCryptoServiceProvider" nocase
        $des2 = "new DES" nocase
        $rc2  = "RC2CryptoServiceProvider" nocase
        $3des1 = "TripleDESCryptoServiceProvider" nocase
        $3des2 = "new TripleDES" nocase

    condition:
        any of them
}

rule ASPX_Crypto_InsecureRandom
{
    meta:
        id          = "aspx-crypto-003"
        name        = "Insecure Random — System.Random for Security Purposes"
        severity    = "MEDIUM"
        confidence  = "HIGH"
        category    = "crypto"
        description = "System.Random is predictable and must not be used for tokens, nonces, or passwords."
        remediation = "Use RNGCryptoServiceProvider or RandomNumberGenerator.GetBytes()."
        cwe         = "CWE-338"

    strings:
        $r1 = "new Random()" nocase
        $r2 = "new System.Random()" nocase

    condition:
        any of them
}

rule ASPX_Crypto_HardcodedKey
{
    meta:
        id          = "aspx-crypto-004"
        name        = "Hardcoded Encryption Key or IV"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "crypto"
        description = "AES key or IV is hardcoded as a byte array — all encrypted data can be decrypted if source is exposed."
        remediation = "Store keys in environment variables or Azure Key Vault."
        cwe         = "CWE-321"

    strings:
        $key1 = /\.Key\s*=\s*new\s+byte/ nocase
        $key2 = /\.IV\s*=\s*new\s+byte/ nocase
        $key3 = /AesKey\s*=\s*"/ nocase
        $key4 = /encryptionKey\s*=\s*"/ nocase

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────
// INSECURE DESERIALIZATION
// ─────────────────────────────────────────────────────────────

rule ASPX_Deserialize_BinaryFormatter
{
    meta:
        id          = "aspx-deser-001"
        name        = "Insecure Deserialization — BinaryFormatter"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "deserialization"
        description = "BinaryFormatter.Deserialize() can lead to RCE via ysoserial.net gadget chains."
        remediation = "Replace with System.Text.Json or Newtonsoft.Json (TypeNameHandling.None)."
        cwe         = "CWE-502"
        owasp       = "A08:2021"

    strings:
        $bf    = "BinaryFormatter" nocase
        $ndc   = "NetDataContractSerializer" nocase
        $soap  = "SoapFormatter" nocase
        $los   = "LosFormatter" nocase
        $deser = ".Deserialize(" nocase

    condition:
        (any of ($bf, $ndc, $soap, $los)) and $deser
}

rule ASPX_Deserialize_TypeNameHandling
{
    meta:
        id          = "aspx-deser-002"
        name        = "JSON.NET TypeNameHandling Not None — Potential RCE"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "deserialization"
        description = "TypeNameHandling != None allows $type properties to instantiate arbitrary .NET types."
        remediation = "Always use TypeNameHandling.None. Use SerializationBinder allowlist if polymorphism is needed."
        cwe         = "CWE-502"

    strings:
        $th1 = /TypeNameHandling\s*=\s*TypeNameHandling\.All/ nocase
        $th2 = /TypeNameHandling\s*=\s*TypeNameHandling\.Auto/ nocase
        $th3 = /TypeNameHandling\s*=\s*TypeNameHandling\.Objects/ nocase
        $th4 = /TypeNameHandling\s*=\s*TypeNameHandling\.Arrays/ nocase

    condition:
        any of them
}

rule ASPX_Deserialize_JavaScriptSerializer
{
    meta:
        id          = "aspx-deser-003"
        name        = "JavaScriptSerializer with Resolver — Potential Type Confusion"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "deserialization"
        description = "JavaScriptSerializer with a type resolver registered can deserialize arbitrary types."
        remediation = "Replace with System.Text.Json. Never register SimpleTypeResolver."
        cwe         = "CWE-502"

    strings:
        $jss   = "JavaScriptSerializer" nocase
        $deser = /\.Deserialize\s*<|\.DeserializeObject\s*\(/ nocase

    condition:
        $jss and $deser
}

// ─────────────────────────────────────────────────────────────
// FILE OPERATIONS / PATH TRAVERSAL
// ─────────────────────────────────────────────────────────────

rule ASPX_PathTraversal_FileIO
{
    meta:
        id          = "aspx-lfi-001"
        name        = "Path Traversal via File.Open / ReadAllText with User Input"
        severity    = "CRITICAL"
        confidence  = "HIGH"
        category    = "file_operations"
        description = "System.IO.File methods called with user-controlled path — allows reading arbitrary server files."
        remediation = "Resolve full path and assert it starts within expected base directory."
        cwe         = "CWE-22"
        owasp       = "A01:2021"

    strings:
        $f1  = "File.Open(" nocase
        $f2  = "File.ReadAllText(" nocase
        $f3  = "File.ReadAllBytes(" nocase
        $f4  = "File.OpenRead(" nocase
        $f5  = "new FileStream(" nocase
        $src1 = "Request.QueryString" nocase
        $src2 = "Request.Form" nocase
        $src3 = /Request\[/ nocase

    condition:
        (any of ($f*)) and (any of ($src*))
}

rule ASPX_PathTraversal_ServerMapPath
{
    meta:
        id          = "aspx-lfi-002"
        name        = "Path Traversal via Server.MapPath with User Input"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "file_operations"
        description = "Server.MapPath called with user-supplied value — enables mapping to paths outside web root."
        remediation = "Whitelist acceptable paths; validate resolved path starts within web root."
        cwe         = "CWE-22"

    strings:
        $mp   = "Server.MapPath(" nocase
        $src1 = "Request.QueryString" nocase
        $src2 = "Request.Form" nocase
        $src3 = /Request\[/ nocase

    condition:
        $mp and (any of ($src*))
}

rule ASPX_FileUpload_ClientFilename
{
    meta:
        id          = "aspx-upload-001"
        name        = "File Upload Saves Using Client-Supplied Filename"
        severity    = "HIGH"
        confidence  = "HIGH"
        category    = "file_operations"
        description = ".SaveAs() called with client-supplied .FileName — path traversal or shell upload risk."
        remediation = "Generate server-side GUID filename + validated whitelisted extension."
        cwe         = "CWE-434"
        owasp       = "A03:2021"

    strings:
        $sa  = ".SaveAs(" nocase
        $fn  = ".FileName" nocase

    condition:
        $sa and $fn
}

rule ASPX_FileUpload_NoExtensionCheck
{
    meta:
        id          = "aspx-upload-002"
        name        = "File Upload Without Extension Validation"
        severity    = "HIGH"
        confidence  = "MEDIUM"
        category    = "file_operations"
        description = "File upload handler saves file without checking extension or content-type — web shell upload possible."
        remediation = "Whitelist extensions; validate magic bytes; rename to GUID; store outside web root."
        cwe         = "CWE-434"

    strings:
        $src  = /HttpPostedFile|IFormFile|Request\.Files/ nocase
        $save = /\.SaveAs\(|\.CopyTo\(|File\.WriteAllBytes/ nocase
        $ext  = /\.Extension|Path\.GetExtension|allowedExtensions/ nocase

    condition:
        $src and $save and not $ext
}
