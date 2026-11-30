@echo off
TITLE CyberShield Pyme - Paso 2: Iniciar 24/7 (Web + Sensor)

REM Solicitar permisos de Administrador automaticamente
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Solicitando permisos de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo   CYBERSHIELD PYME - ENCENDER SISTEMA 24/7 (WEB + SENSOR)
echo   Segundo plano oculto + Inicio automatico con Windows
echo ==========================================================
echo.

cd /d "%~dp0"

if not exist "venv\Scripts\python.exe" (
    echo [!] ERROR: El entorno aun no esta instalado.
    echo     Ejecuta primero "1_instalar.bat".
    pause
    exit /b 1
)

if not exist ".env" (
    echo [!] ERROR: No se encontro el archivo .env.
    echo     Ejecuta primero "1_instalar.bat" para configurar las contraseñas.
    pause
    exit /b 1
)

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

echo [*] Registrando auto-inicio y arrancando Web + Sensor ocultos...
echo [*] Espere unos segundos mientras se verifica que el sistema responda...
echo.

"venv\Scripts\python.exe" demonio_servicio.py --instalar-windows --con-sensor %*

if errorlevel 1 (
    echo.
    echo [!] Hubo un problema al iniciar en segundo plano.
    echo     Revisa los logs en la carpeta "logs\" para mas detalles.
) else (
    echo.
    echo ==========================================================
    echo   [OK] CYBERSHIELD PYME ACTIVO EN SEGUNDO PLANO (24/7)
    echo   Ya puedes cerrar esta ventana; todo seguira funcionando
    echo   oculto y arrancara solo cuando se encienda la PC.
    echo ==========================================================
)

echo.
pause
