@cd /d "%SystemRoot%" & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0remove.ps1" %* & (if not "%1"=="-Yes" pause) & exit /b
