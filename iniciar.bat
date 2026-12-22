@echo off
REM Centinela CTI - inicio rapido en Windows (doble clic)
cd /d "%~dp0"
if not exist .venv (
  echo Creando entorno virtual...
  python -m venv .venv || (echo Instala Python 3.10+ desde https://www.python.org y marca "Add to PATH" & pause & exit /b 1)
  call .venv\Scripts\activate.bat
  python -m pip install --upgrade pip
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate.bat
)
streamlit run app.py
