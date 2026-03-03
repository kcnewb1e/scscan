<%@ Page Language="C#" ValidateRequest="false" EnableViewStateMac="false" %>
<%@ Import Namespace="System.Data.SqlClient" %>
<html>
<head><title>Login</title></head>
<body>
<%
    // EDB-32898 pattern: login.asp SQL Injection (Absolute Form Processor XE)
    // EDB-25703: Active News Manager login.asp SQL Injection
    string username = Request.QueryString["user"];
    string password = Request.Form["pass"];

    // VULN: SQL Injection via direct string concatenation — no parameterization
    string query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'";
    SqlConnection conn = new SqlConnection("Server=localhost;Database=app;User Id=sa;Password=P@ssw0rd123;");
    SqlCommand cmd = new SqlCommand(query, conn);

    // VULN: Reflected XSS via Response.Write without HtmlEncode
    Response.Write("Welcome: " + Request.QueryString["name"]);

    // VULN: Inline expression without encoding
%>
    <p>Hello <%= Request.QueryString["msg"] %></p>
    <p>Debug: <%= Request["debug"] %></p>
<%
    // VULN: SQL Injection via ExecuteReader
    SqlDataAdapter da = new SqlDataAdapter();
    da.SelectCommand = cmd;
    string rawSql = "SELECT id FROM orders WHERE id=" + Request.Form["id"];
    SqlCommand cmd2 = new SqlCommand(rawSql, conn);
    cmd2.ExecuteReader();

    // VULN: Open Redirect
    Response.Redirect(Request.QueryString["returnUrl"]);
%>
</body>
</html>
