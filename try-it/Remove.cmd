@rem It deletes its own folder, and (goto) makes Windows stop reading this file first.
@cd /d "%SystemRoot%" & (goto) 2>nul & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0remove.ps1" %* & if not "%1"=="-Yes" pause
