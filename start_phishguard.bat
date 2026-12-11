@echo off
cd /d "%~dp0"
echo Starting PhishGuard server...
start "" cmd /c "timeout /t 3 /nobreak >nul & start http://127.0.0.1:5000"
python app.py
pause
