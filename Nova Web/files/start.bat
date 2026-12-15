@echo off
cd /d "%~dp0"
echo Starting Nova Phone. Open http://localhost:8000 in your browser.
py server.py
echo.
echo The server stopped. Read the message above, then press any key.
pause
