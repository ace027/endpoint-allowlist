@powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %* & if not "%1"=="-Yes" pause
