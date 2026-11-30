@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "PY="
if exist "D:\anacon\python.exe" set "PY=D:\anacon\python.exe"
if not defined PY where py >nul 2>&1 && set "PY=py -3"
if not defined PY where python >nul 2>&1 && set "PY=python"
if not defined PY (
    echo [%date% %time%] Python not found >> "%SCRIPT_DIR%auto_login.log"
    exit /b 1
)
echo ==== %date% %time% ==== >> "%SCRIPT_DIR%auto_login.log"
"%PY%" "%SCRIPT_DIR%campus_login.py" >> "%SCRIPT_DIR%auto_login.log" 2>&1
endlocal
