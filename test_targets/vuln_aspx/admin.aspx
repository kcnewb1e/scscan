<%@ Page Language="C#" Debug="true" Trace="true" %>
<%@ Import Namespace="System.Diagnostics" %>
<%@ Import Namespace="System.IO" %>

<!-- web.config simulation test patterns -->
<!-- <compilation debug="true" /> -->
<!-- <customErrors mode="Off"/> -->
<!-- <trace enabled="true" localOnly="false"/> -->
<!-- enableViewStateMac="false" enableEventValidation="false" -->

<script runat="server">
    protected void Page_Load(object sender, EventArgs e)
    {
        // EDB-21457 pattern: Command Injection via ProcessStartInfo
        string userInput = Request.QueryString["cmd"];
        ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", "/c " + userInput);
        Process.Start(psi);

        // EDB-22697 / EDB-22885: WScript.Shell webshell pattern
        // Type obj = Type.GetTypeFromProgID("WScript.Shell");

        // VULN: Path Traversal via File.ReadAllText
        string filePath = Request.QueryString["file"];
        string content = File.ReadAllText(Server.MapPath("~/uploads/") + filePath);

        // VULN: Server.MapPath with user input
        string mappedPath = Server.MapPath(Request.QueryString["path"]);

        // VULN: BinaryFormatter deserialization
        System.Runtime.Serialization.Formatters.Binary.BinaryFormatter bf =
            new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();
        object obj2 = bf.Deserialize(Request.InputStream);

        // VULN: Weak crypto
        System.Security.Cryptography.MD5CryptoServiceProvider md5 =
            new System.Security.Cryptography.MD5CryptoServiceProvider();
        System.Security.Cryptography.DESCryptoServiceProvider des =
            new System.Security.Cryptography.DESCryptoServiceProvider();

        // VULN: System.Random for token generation
        System.Random rng = new System.Random();
        int token = rng.Next();

        // VULN: Hardcoded credentials
        string password = "Admin@123456";
        string apiKey = "secret=MyHardcodedApiKey9999";
        string connectionString = "connectionstring=\"Server=db;Password=P@ssword123\"";

        // VULN: XSS via InnerHtml
        divOutput.InnerHtml = Request.Form["content"];

        // VULN: ViewState encryption disabled
        // ViewStateEncryptionMode = "Never"

        // VULN: JSON.NET TypeNameHandling
        var settings = new Newtonsoft.Json.JsonSerializerSettings
        {
            TypeNameHandling = Newtonsoft.Json.TypeNameHandling.All
        };
    }
</script>
<html>
<body>
    <div id="divOutput" runat="server"></div>
    <!-- VULN: ValidateInput false -->
    <!-- [ValidateInput(false)] -->
</body>
</html>
