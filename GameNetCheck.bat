@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>&1
if errorlevel 1 (
  where python >nul 2>&1 || (
    echo [GameNetCheck] Python не найден. Установите Python 3 и добавьте его в PATH.
    pause
    exit /b 1
  )
  set PYTHON=python
) else (
  set PYTHON=py -3
)

%PYTHON% -m pip show fastapi uvicorn psutil scapy >nul 2>&1
if errorlevel 1 (
  echo [GameNetCheck] Устанавливаются зависимости...
  %PYTHON% -m pip install -r "%~dp0requirements.txt"
  if errorlevel 1 (
    echo [GameNetCheck] Не удалось установить зависимости.
    pause
    exit /b 1
  )
)

net session >nul 2>&1
if errorlevel 1 (
  echo [GameNetCheck] Требуются права администратора для ETW и Npcap.
  echo Запустите GameNetCheck.bat от имени администратора.
  pause
  exit /b 1
)

if not exist "%SystemRoot%\System32\Npcap\NPF.sys" (
  echo [GameNetCheck] Npcap не найден.
  echo Установите Npcap с поддержкой WinPcap API/Npcap in WinPcap API-compatible Mode:
  echo https://npcap.com/
  pause
  exit /b 1
)

start "" /b %PYTHON% "%~dp0scripts\GameNetCheck.py"
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8765/"

echo GameNetCheck работает на http://127.0.0.1:8765/
pause
