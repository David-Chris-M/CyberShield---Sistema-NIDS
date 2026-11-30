@echo off
TITLE CyberShield Pyme - Iniciar en Segundo Plano (Web + Sensor)

REM Solicitar permisos de Administrador automaticamente al hacer doble clic
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Solicitando permisos de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo   CYBERSHIELD PYME - WEB + SENSOR EN SEGUNDO PLANO (24/7)
echo   Modo Administrador + Inicio automatico con Windows
echo ==========================================================
echo.

cd /d "%~dp0"

REM Verificacion de artefactos del modelo
if not exist "ml\models\ddos_cnn_model.keras" (
    echo [!] ERROR: No se encontro ml\models\ddos_cnn_model.keras
    pause
    exit /b 1
)

if not exist "ml\models\scaler.pkl" (
    echo [!] ERROR: No se encontro ml\models\scaler.pkl
    pause
    exit /b 1
)

set "PYTHON_CMD=python"
if exist "venv\Scripts\python.exe" set "PYTHON_CMD=venv\Scripts\python.exe"

echo [*] Registrando inicio automatico y arrancando Web + Sensor ocultos...
echo [*] Espere unos segundos mientras se verifica que el sistema responda...
echo.

"%PYTHON_CMD%" demonio_servicio.py --instalar-windows --con-sensor %*

if errorlevel 1 (
    echo.
    echo [!] Hubo un problema al iniciar en segundo plano.
    echo     Revisa los logs en la carpeta "logs\" para mas detalles.
) else (
    echo.
    echo ==========================================================
    echo   [OK] WEB + SENSOR ACTIVOS EN SEGUNDO PLANO (24/7)
    echo   Ya puedes cerrar esta ventana; todo seguira funcionando
    echo   oculto y arrancara solo cuando se encienda la PC.
    echo ==========================================================
)

echo.
pause
