@echo off
setlocal
cd /d "%~dp0"

if "%~1"=="" (
  echo Drag a .py file onto review.bat, or run: review.bat path\to\file.py [--explain]
  pause
  exit /b 2
)

if not exist inbox mkdir inbox
if not exist reports mkdir reports

copy /y "%~1" "inbox\%~nx1" >nul
if errorlevel 1 (
  echo Could not copy the file.
  pause
  exit /b 1
)

"agent_env\Scripts\python.exe" -m src.main "inbox\%~nx1" --output "reports\%~n1.md" %2 %3
if errorlevel 1 (
  echo.
  echo The review did not finish. See the message above.
  pause
  exit /b 1
)

start "" "reports\%~n1.md"
pause
