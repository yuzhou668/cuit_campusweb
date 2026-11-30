@echo off
setlocal
set "PY="
if exist "D:\anacon\python.exe" set "PY=D:\anacon\python.exe"
if not defined PY where py >nul 2>&1 && set "PY=py -3"
if not defined PY where python >nul 2>&1 && set "PY=python"
if not defined PY (
    echo [ERROR] Python not found in PATH.
    pause
    exit /b 1
)
%PY% "%~dp0campus_login.py" --debug %*
pause
endlocal
