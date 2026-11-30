@echo off
TITLE CyberShield Pyme - Detener Segundo Plano

REM Solicitar permisos de Administrador automaticamente al hacer doble clic
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Solicitando permisos de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo   CYBERSHIELD PYME - DETENER SERVICIO EN SEGUNDO PLANO
echo ==========================================================
echo.

cd /d "%~dp0"

set "PYTHON_CMD=python"
if exist "venv\Scripts\python.exe" set "PYTHON_CMD=venv\Scripts\python.exe"

echo [*] Deteniendo Web y Sensor en segundo plano y quitando auto-inicio...
echo.

"%PYTHON_CMD%" demonio_servicio.py --desinstalar-windows

if errorlevel 1 (
    echo.
    echo [!] Ocurrio un error al detener o eliminar la tarea programada.
    echo     Revisa los logs en la carpeta "logs\" para mas detalles.
) else (
    echo.
    echo ==========================================================
    echo   [OK] WEB + SENSOR DETENIDOS Y AUTO-INICIO DESACTIVADO
    echo ==========================================================
)

echo.
pause
