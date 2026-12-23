@echo off
cd /d "%~dp0"
py -3 earnapp_proxy_checker.py
if errorlevel 1 pause
