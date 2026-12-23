@echo off
chcp 65001 >nul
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

sc query npcap >nul 2>&1
if errorlevel 1 sc query npf >nul 2>&1
if errorlevel 1 (
  echo [GameNetCheck] Npcap не найден или служба захвата недоступна.
  echo Установите Npcap с режимом совместимости WinPcap и включите службу Npcap:
  echo https://npcap.com/
  pause
  exit /b 1
)

if not exist "%~dp0collectors\EtwCollector.exe" if not exist "%~dp0collectors\bin\Release\net8.0\EtwCollector.exe" (
  echo [GameNetCheck] ETW-сборщик недоступен.
  echo Соберите collectors\EtwCollector.csproj через dotnet build -c Release.
  pause
  exit /b 1
)

start "GameNetCheck Server" /b %PYTHON% "%~dp0scripts\GameNetCheck.py"
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8765/"

echo GameNetCheck работает на http://127.0.0.1:8765/
echo Закройте это окно для остановки приложения.
pause
curl.exe -s -X POST "http://127.0.0.1:8765/api/shutdown" >nul 2>&1
timeout /t 2 /nobreak >nul
taskkill /FI "WINDOWTITLE eq GameNetCheck Server*" /T /F >nul 2>&1
exit /b 0
