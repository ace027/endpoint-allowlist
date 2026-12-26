@powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
@set result=%errorlevel%
@if not "%1"=="-Yes" pause
@exit /b %result%
