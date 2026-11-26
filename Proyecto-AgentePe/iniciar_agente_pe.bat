@echo off
setlocal
title Agente PE - Inicio del sistema
cd /d "%~dp0"
if not exist "venv\Scripts\activate.bat" (
    echo [!] No existe venv\Scripts\activate.bat. Cree el entorno con python -m venv venv e instale requirements.txt.
    exit /b 1
)
call "venv\Scripts\activate.bat"
echo [1/4] Inicializando base de datos...
python db\init_db.py
if errorlevel 1 (
    echo [!] Fallo la inicializacion de PostgreSQL. Revise .env y el servicio. Inicio cancelado.
    exit /b 1
)
echo [2/4] Iniciando servidor central...
start "Agente PE - Servidor" cmd /k "python servidor\servidor.py"
timeout /t 2 /nobreak >nul
echo [3/4] Iniciando sensor...
if /I "%~1"=="demo" (
    start "Agente PE - Sensor demo" cmd /k "python sensor\sensor.py --demo"
) else (
    echo [!] La captura requiere una terminal como Administrador y Npcap instalado.
    if "%~1"=="" (
        start "Agente PE - Sensor" cmd /k "python sensor\sensor.py"
    ) else (
        start "Agente PE - Sensor" cmd /k "python sensor\sensor.py --iface "%~1""
    )
)
echo [4/4] Iniciando consola web...
start "Agente PE - Consola web" cmd /k "python consola_web\app.py"
echo Agente PE iniciado. Cada componente tiene su propia terminal.
echo La consola web se abre en el navegador. Consola de escritorio opcional: python consola\consola_gui.py
endlocal
