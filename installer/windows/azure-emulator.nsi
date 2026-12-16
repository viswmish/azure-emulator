; Windows installer for the Azure Emulator.
; Build:  makensis /DVERSION=0.1.0 /DEXE=path\to\azure-emulator.exe /DOUTFILE=AzureEmulatorSetup.exe azure-emulator.nsi
; Silent install: AzureEmulatorSetup.exe /S [/D=C:\path]   Silent uninstall: uninstall.exe /S

Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef EXE
  !define EXE "..\..\target\release\azure-emulator.exe"
!endif
!ifndef OUTFILE
  !define OUTFILE "AzureEmulatorSetup-${VERSION}.exe"
!endif
!define PRODUCT "Azure Emulator"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\AzureEmulator"
!define CONSOLE_URL "http://127.0.0.1:9298/__admin/console"

Name "${PRODUCT} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\${PRODUCT}"
InstallDirRegKey HKCU "Software\AzureEmulator" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "${PRODUCT} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${PRODUCT}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${PRODUCT} setup"
VIAddVersionKey "LegalCopyright" "CC0-1.0"

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "This installs the ${PRODUCT}, a local emulator of Azure services: ARM, Entra ID, Blob, Queue, Table, Key Vault, App Configuration, Cosmos DB, Service Bus and Event Grid.$\r$\n$\r$\nIt installs for your user account only and needs no administrator rights."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Start the emulator now"
!define MUI_FINISHPAGE_RUN_FUNCTION StartEmulator
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Open the request console"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION OpenConsole
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; Returns 0 on the stack when azure-emulator.exe is running.
!macro IS_RUNNING
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq azure-emulator.exe" /NH | find /I "azure-emulator.exe"'
  Pop $0
  Pop $1
!macroend

!macro STOP_IF_RUNNING
  !insertmacro IS_RUNNING
  ${If} $0 == 0
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "The ${PRODUCT} is running. Stop it and continue?" /SD IDOK IDOK +2
    Abort
    nsExec::ExecToLog 'taskkill /IM azure-emulator.exe /F'
    Sleep 1000
  ${EndIf}
!macroend

Function .onInit
  !insertmacro STOP_IF_RUNNING
FunctionEnd

Section "${PRODUCT} (required)" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${EXE}"
  File "start-emulator.cmd"
  File "trust-certificate.cmd"
  File "path-tools.ps1"
  File /oname=README.md "..\..\README.md"
  WriteINIStr "$INSTDIR\Request Console.url" "InternetShortcut" "URL" "${CONSOLE_URL}"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "Software\AzureEmulator" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${PRODUCT}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${PRODUCT} contributors"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\azure-emulator.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Start menu shortcuts" SecStartMenu
  CreateDirectory "$SMPROGRAMS\${PRODUCT}"
  CreateShortcut "$SMPROGRAMS\${PRODUCT}\${PRODUCT}.lnk" "$INSTDIR\start-emulator.cmd" "" "$INSTDIR\azure-emulator.exe" 0
  CreateShortcut "$SMPROGRAMS\${PRODUCT}\Request Console.lnk" "$INSTDIR\Request Console.url"
  CreateShortcut "$SMPROGRAMS\${PRODUCT}\Trust the emulator certificate.lnk" "$INSTDIR\trust-certificate.cmd"
  CreateShortcut "$SMPROGRAMS\${PRODUCT}\README.lnk" "$INSTDIR\README.md"
  CreateShortcut "$SMPROGRAMS\${PRODUCT}\Uninstall.lnk" "$INSTDIR\uninstall.exe"
SectionEnd

Section /o "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\${PRODUCT}.lnk" "$INSTDIR\start-emulator.cmd" "" "$INSTDIR\azure-emulator.exe" 0
SectionEnd

Section "Add to PATH" SecPath
  nsExec::ExecToLog 'powershell -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\path-tools.ps1" -Action Add -Dir "$INSTDIR"'
  WriteRegDWORD HKCU "Software\AzureEmulator" "OnPath" 1
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=2000
SectionEnd

LangString DESC_Main ${LANG_ENGLISH} "The emulator, its helper scripts and an uninstaller."
LangString DESC_StartMenu ${LANG_ENGLISH} "Shortcuts to start the emulator, open the request console and trust its certificate."
LangString DESC_Desktop ${LANG_ENGLISH} "A desktop shortcut that starts the emulator."
LangString DESC_Path ${LANG_ENGLISH} "Lets you run azure-emulator from any terminal (new terminals only)."
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} $(DESC_Main)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu} $(DESC_StartMenu)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_Desktop)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecPath} $(DESC_Path)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function StartEmulator
  ExecShell "open" "$INSTDIR\start-emulator.cmd"
FunctionEnd

Function OpenConsole
  ; Give a just-started emulator a moment to listen.
  Sleep 2000
  ExecShell "open" "${CONSOLE_URL}"
FunctionEnd

Function un.onInit
  !insertmacro STOP_IF_RUNNING
FunctionEnd

Section "Uninstall"
  ReadRegDWORD $0 HKCU "Software\AzureEmulator" "OnPath"
  ${If} $0 == 1
    nsExec::ExecToLog 'powershell -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\path-tools.ps1" -Action Remove -Dir "$INSTDIR"'
    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=2000
  ${EndIf}

  ; Remove the emulator's CA from the user's trusted roots, if it was added.
  nsExec::ExecToLog 'certutil -user -delstore Root "Azure Emulator Local CA"'

  Delete "$INSTDIR\azure-emulator.exe"
  Delete "$INSTDIR\start-emulator.cmd"
  Delete "$INSTDIR\trust-certificate.cmd"
  Delete "$INSTDIR\path-tools.ps1"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Request Console.url"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${PRODUCT}\*.lnk"
  RMDir "$SMPROGRAMS\${PRODUCT}"
  Delete "$DESKTOP\${PRODUCT}.lnk"

  ; The data folder holds the CA and credentials; keep it unless asked.
  MessageBox MB_YESNO|MB_ICONQUESTION "Also delete the emulator's data folder ($PROFILE\.azure\emulator)? It holds the certificate authority, credentials and settings." /SD IDNO IDNO +2
  RMDir /r "$PROFILE\.azure\emulator"

  DeleteRegKey HKCU "${UNINST_KEY}"
  DeleteRegKey HKCU "Software\AzureEmulator"
SectionEnd
