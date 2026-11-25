@echo off
rem Starts the Sentinel dashboard (127.0.0.1:8765) and opens it. Right-click > Run as administrator for full visibility.
cd /d "%~dp0"
start "" pythonw "%~dp0server.py" --open
