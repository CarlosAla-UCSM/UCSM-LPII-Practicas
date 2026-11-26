@echo off
setlocal
title Agente PE - Consola web
cd /d "%~dp0"
if not exist "venv\Scripts\activate.bat" (
    echo [!] No existe venv\Scripts\activate.bat. Cree el entorno con python -m venv venv e instale requirements.txt.
    exit /b 1
)
call "venv\Scripts\activate.bat"
python consola_web\app.py %*
endlocal
