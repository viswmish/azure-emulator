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
echo Removing earlier copies of "Azure Emulator Local CA" from your trusted root certificates.
echo Windows may ask you to confirm each one.
powershell -NoProfile -Command "Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*CN=Azure Emulator Local CA*' } | Remove-Item"
echo Adding "Azure Emulator Local CA" to your trusted root certificates.
echo Windows asks you to confirm.
certutil -user -addstore Root "%CA%"
pause
