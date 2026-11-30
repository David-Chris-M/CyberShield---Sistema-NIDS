@echo off
TITLE CyberShield Pyme - Paso 3: Detener 24/7

REM Solicitar permisos de Administrador automaticamente
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Solicitando permisos de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo   CYBERSHIELD PYME - DETENER SISTEMA EN SEGUNDO PLANO
echo ==========================================================
echo.

cd /d "%~dp0"

set "PYTHON_CMD=python"
if exist "venv\Scripts\python.exe" set "PYTHON_CMD=venv\Scripts\python.exe"

echo [*] Deteniendo Web + Sensor en segundo plano y quitando auto-inicio...
echo.

"%PYTHON_CMD%" demonio_servicio.py --desinstalar-windows

if errorlevel 1 (
    echo.
    echo [!] Ocurrio un error al detener o eliminar la tarea programada.
    echo     Revisa los logs en la carpeta "logs\" para mas detalles.
) else (
    echo.
    echo ==========================================================
    echo   [OK] SISTEMA DETENIDO Y AUTO-INICIO DESACTIVADO
    echo ==========================================================
)

echo.
pause
