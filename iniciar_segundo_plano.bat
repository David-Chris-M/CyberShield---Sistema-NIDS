@echo off
setlocal EnableExtensions
TITLE CyberShield Pyme - Instalador y Arranque 24/7 (Web + Sensor)

REM ==========================================================
REM  0. Solicitar permisos de Administrador automaticamente
REM ==========================================================
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Solicitando permisos de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo   CYBERSHIELD PYME - INSTALACION Y ARRANQUE 24/7
echo   Modo Administrador + Web + Sensor + Auto-inicio Windows
echo ==========================================================
echo.

cd /d "%~dp0"

REM ==========================================================
REM  1. Verificar / Instalar Python (solo si aun no existe venv)
REM ==========================================================
set "SYS_PYTHON="
if exist "venv\Scripts\python.exe" goto :check_npcap

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "SYS_PYTHON=python"
    goto :python_ok
)

for %%P in (
    "C:\Program Files\Python311\python.exe"
    "C:\Program Files\Python310\python.exe"
    "C:\Program Files\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
) do (
    if exist %%~P (
        set "SYS_PYTHON=%%~P"
        goto :python_ok
    )
)

echo [*] Python 3.10+ no detectado. Descargando e instalando Python 3.11.9 automaticamente...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$url='https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe'; $out=Join-Path $env:TEMP 'python-3.11.9-amd64.exe'; Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing; Start-Process -FilePath $out -ArgumentList '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0' -Wait; Remove-Item $out -Force -ErrorAction SilentlyContinue"

if exist "C:\Program Files\Python311\python.exe" (
    set "SYS_PYTHON=C:\Program Files\Python311\python.exe"
    goto :python_ok
)

echo [!] ERROR: No se pudo instalar Python automaticamente.
echo     Instala Python 3.11 manualmente desde https://www.python.org/downloads/
echo     marcando "Add Python to PATH" y vuelve a ejecutar este archivo.
pause
exit /b 1

:python_ok
echo [OK] Python verificado (%SYS_PYTHON%).

REM ==========================================================
REM  2. Verificar / Instalar Npcap (para captura de red en vivo)
REM ==========================================================
:check_npcap
if exist "C:\Windows\System32\Npcap\wpcap.dll" goto :npcap_ok
if exist "C:\Windows\SysWOW64\Npcap\wpcap.dll" goto :npcap_ok

echo.
echo [*] Npcap no detectado (requerido para captura de red en vivo).
echo [*] Descargando e iniciando el instalador oficial de Npcap...
echo     En la ventana que se abrira, haz clic en: I Agree -^> Install -^> Finish.
echo     (Asegurate de dejar marcada la opcion WinPcap API-compatible Mode).
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "try { $html=(Invoke-WebRequest -Uri 'https://npcap.com/#download' -UseBasicParsing -TimeoutSec 15).Content; $m=[regex]::Match($html,'dist/npcap-[0-9.]+\.exe'); if ($m.Success) { $url='https://npcap.com/'+$m.Value; $out=Join-Path $env:TEMP 'npcap-installer.exe'; Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing; Start-Process -FilePath $out -Wait; Remove-Item $out -Force -ErrorAction SilentlyContinue } else { Start-Process 'https://npcap.com/#download' } } catch { Start-Process 'https://npcap.com/#download' }"

if not exist "C:\Windows\System32\Npcap\wpcap.dll" if not exist "C:\Windows\SysWOW64\Npcap\wpcap.dll" (
    echo [!] AVISO: Npcap aun no fue detectado. El servidor web igual funcionara,
    echo     pero el sensor de trafico en vivo necesitara Npcap instalado.
)
goto :check_venv

:npcap_ok
echo [OK] Npcap detectado.

REM ==========================================================
REM  3. Crear entorno virtual (venv) e instalar requirements.txt
REM ==========================================================
:check_venv
if not exist "venv\Scripts\python.exe" (
    echo.
    echo [*] Creando entorno virtual Python (venv)...
    "%SYS_PYTHON%" -m venv venv
    if errorlevel 1 (
        echo [!] ERROR: No se pudo crear el entorno virtual venv.
        pause
        exit /b 1
    )
    echo [*] Instalando dependencias del sistema (primera vez, puede tardar unos minutos)...
    "venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>&1
    "venv\Scripts\pip.exe" install -r requirements.txt
    if errorlevel 1 (
        echo [!] ERROR: Fallo la instalacion de requirements.txt.
        pause
        exit /b 1
    )
    echo [OK] Dependencias instaladas correctamente.
) else (
    echo [OK] Entorno virtual venv listo.
)

set "PYTHON_CMD=venv\Scripts\python.exe"

REM ==========================================================
REM  4. Configurar .env si aun no existe (Admin + SOAR + LAN/HTTPS)
REM ==========================================================
if not exist ".env" (
    echo.
    "%PYTHON_CMD%" configurar_entorno_empresa.py
    if errorlevel 1 (
        echo [!] ERROR: No se pudo generar el archivo .env.
        pause
        exit /b 1
    )
) else (
    echo [OK] Configuracion .env detectada.
)

REM ==========================================================
REM  5. Verificar artefactos del modelo IA Conv1D
REM ==========================================================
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

echo [OK] Artefactos Conv1D verificados.
echo.

REM ==========================================================
REM  6. Registrar auto-inicio y arrancar Web + Sensor ocultos 24/7
REM ==========================================================
echo [*] Registrando inicio automatico y arrancando Web + Sensor en segundo plano...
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
    echo   [OK] CYBERSHIELD PYME ACTIVO EN SEGUNDO PLANO (24/7)
    echo   Web + Sensor corriendo ocultos y con auto-inicio Windows.
    echo   Ya puedes cerrar esta ventana.
    echo ==========================================================
)

echo.
pause
