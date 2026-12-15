@echo off
cd /d "%~dp0"
python benchmark.py
if errorlevel 1 echo Benchmark did not finish. Please send a screenshot of the error.
pause
