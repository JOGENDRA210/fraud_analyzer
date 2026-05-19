@echo off
cd /d "%~dp0\.."
python fraud_analyzer\local_monitor.py run --officer-id OFF001
pause

