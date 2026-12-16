@echo off
setlocal
set "CA=%USERPROFILE%\.azure\emulator\ca.pem"
if defined EMULATOR_HOME set "CA=%EMULATOR_HOME%\ca.pem"
if not exist "%CA%" (
  echo The emulator has not created its certificate authority yet.
  echo Start the emulator once, then run this again.
  echo Expected at: %CA%
  pause
  exit /b 1
)
echo Adding "Azure Emulator Local CA" to your trusted root certificates.
echo Windows asks you to confirm.
certutil -user -addstore Root "%CA%"
pause
