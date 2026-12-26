@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -m argus_cti demo
start "" "sample_output\dashboard.html"
pause
