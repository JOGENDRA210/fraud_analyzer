@echo off
cd /d "%~dp0\.."
python fraud_analyzer\local_monitor.py run-once --officer-id OFF001
pause
