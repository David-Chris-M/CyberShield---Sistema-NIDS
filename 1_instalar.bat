@echo off
setlocal EnableExtensions
TITLE CyberShield Pyme - Paso 1: Instalacion Inicial

REM Solicitar permisos de Administrador automaticamente
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Solicitando permisos de Administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==========================================================
echo   CYBERSHIELD PYME - PASO 1: INSTALACION Y CONFIGURACION
echo ==========================================================
echo.

cd /d "%~dp0"

REM 1. Verificar / Instalar Python 3.10+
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

REM 2. Verificar / Instalar Npcap
:check_npcap
if exist "C:\Windows\System32\Npcap\wpcap.dll" goto :npcap_ok
if exist "C:\Windows\SysWOW64\Npcap\wpcap.dll" goto :npcap_ok

echo.
echo [*] Npcap no detectado (requerido para captura de red en vivo).
echo [*] Descargando e iniciando el instalador oficial de Npcap...
echo     En la ventana que se abrira, haz clic en: I Agree -^> Install -^> Finish.
echo     (Deja marcada la opcion WinPcap API-compatible Mode).
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "try { $html=(Invoke-WebRequest -Uri 'https://npcap.com/#download' -UseBasicParsing -TimeoutSec 15).Content; $m=[regex]::Match($html,'dist/npcap-[0-9.]+\.exe'); if ($m.Success) { $url='https://npcap.com/'+$m.Value; $out=Join-Path $env:TEMP 'npcap-installer.exe'; Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing; Start-Process -FilePath $out -Wait; Remove-Item $out -Force -ErrorAction SilentlyContinue } else { Start-Process 'https://npcap.com/#download' } } catch { Start-Process 'https://npcap.com/#download' }"

if not exist "C:\Windows\System32\Npcap\wpcap.dll" if not exist "C:\Windows\SysWOW64\Npcap\wpcap.dll" (
    echo [!] AVISO: Npcap aun no fue detectado. El servidor web igual funcionara,
    echo     pero el sensor de trafico en vivo necesitara Npcap instalado.
)
goto :check_venv

:npcap_ok
echo [OK] Npcap detectado.

REM 3. Crear entorno virtual (venv) e instalar dependencias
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
    echo [*] Instalando dependencias del sistema (puede tardar unos minutos)...
    "venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>&1
    "venv\Scripts\pip.exe" install -r requirements.txt
    if errorlevel 1 (
        echo [!] ERROR: Fallo la instalacion de requirements.txt.
        pause
        exit /b 1
    )
    echo [OK] Dependencias instaladas correctamente.
) else (
    echo [OK] Entorno virtual venv ya existe.
)

REM 4. Configurar .env (Admin + SOAR + LAN + HTTPS opcional)
echo.
"venv\Scripts\python.exe" configurar_entorno_empresa.py
if errorlevel 1 (
    echo [!] ERROR: No se pudo completar la configuracion del archivo .env.
    pause
    exit /b 1
)

REM 5. Verificar artefactos del modelo IA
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

echo ==========================================================
echo   [OK] INSTALACION COMPLETADA CORRECTAMENTE
echo   Ahora haz doble clic en: 2_iniciar_24x7.bat
echo ==========================================================
echo.
pause
