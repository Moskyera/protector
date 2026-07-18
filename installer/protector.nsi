; Protector Windows installer (NSIS)
; Build with: makensis protector.nsi
; Or: powershell -File build.ps1

Unicode true
CRCCheck on
SetCompressor /SOLID lzma
RequestExecutionLevel admin

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"

; ---- Product ----
!define PRODUCT_NAME "Protector"
!define PRODUCT_VERSION "0.1.0"
!define PRODUCT_PUBLISHER "Protector"
!define PRODUCT_WEB_SITE "https://github.com/protector/protector"
!define PRODUCT_DIR_REGKEY "Software\Microsoft\Windows\CurrentVersion\App Paths\protector-gui.exe"
!define PRODUCT_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define PRODUCT_UNINST_ROOT_KEY "HKLM"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "dist\Protector-Setup-${PRODUCT_VERSION}.exe"
InstallDir "$PROGRAMFILES64\Protector"
InstallDirRegKey HKLM "${PRODUCT_DIR_REGKEY}" ""
ShowInstDetails show
ShowUnInstDetails show

; ---- Modern UI ----
!define MUI_ABORTWARNING
!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\modern-install.ico"
!define MUI_UNICON "${NSISDIR}\Contrib\Graphics\Icons\modern-uninstall.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "LICENSE.txt"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\protector-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Protector"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\README.txt"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Open readme"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Greek"

; ---- Version info ----
VIProductVersion "${PRODUCT_VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey /LANG=1033 "CompanyName" "${PRODUCT_PUBLISHER}"
VIAddVersionKey /LANG=1033 "FileDescription" "Protector Setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "MIT License"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Protector requires 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "Protector" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"

  ; Application binaries (staged by build.ps1)
  File "staging\protector.exe"
  File "staging\protector-gui.exe"
  File "staging\README.txt"
  File "staging\LICENSE.txt"

  ; Start Menu
  CreateDirectory "$SMPROGRAMS\Protector"
  CreateShortCut "$SMPROGRAMS\Protector\Protector.lnk" "$INSTDIR\protector-gui.exe"
  CreateShortCut "$SMPROGRAMS\Protector\Protector CLI.lnk" "$INSTDIR\protector.exe"
  CreateShortCut "$SMPROGRAMS\Protector\Uninstall.lnk" "$INSTDIR\uninstall.exe"

  ; Desktop shortcut
  CreateShortCut "$DESKTOP\Protector.lnk" "$INSTDIR\protector-gui.exe"

  ; Optional: associate .protector files with GUI (open = launch app; user still unlocks)
  WriteRegStr HKCR ".protector" "" "Protector.Vault"
  WriteRegStr HKCR "Protector.Vault" "" "Protector Encrypted Vault"
  WriteRegStr HKCR "Protector.Vault\DefaultIcon" "" "$INSTDIR\protector-gui.exe,0"
  WriteRegStr HKCR "Protector.Vault\shell\open\command" "" '"$INSTDIR\protector-gui.exe"'

  ; Uninstaller
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${PRODUCT_DIR_REGKEY}" "" "$INSTDIR\protector-gui.exe"
  WriteRegStr ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "DisplayName" "$(^Name)"
  WriteRegStr ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "DisplayIcon" "$INSTDIR\protector-gui.exe"
  WriteRegStr ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "URLInfoAbout" "${PRODUCT_WEB_SITE}"
  WriteRegDWORD ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "NoModify" 1
  WriteRegDWORD ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  SetRegView 64

  ; IMPORTANT: Never delete user vault files (*.protector) outside $INSTDIR
  MessageBox MB_YESNO|MB_ICONINFORMATION \
    "Before uninstalling: export/copy your .protector vault file if you still need it.$\r$\n$\r$\nContinue uninstall?" \
    IDYES +2
  Abort

  Delete "$INSTDIR\protector.exe"
  Delete "$INSTDIR\protector-gui.exe"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\Protector\Protector.lnk"
  Delete "$SMPROGRAMS\Protector\Protector CLI.lnk"
  Delete "$SMPROGRAMS\Protector\Uninstall.lnk"
  RMDir "$SMPROGRAMS\Protector"
  Delete "$DESKTOP\Protector.lnk"

  DeleteRegKey ${PRODUCT_UNINST_ROOT_KEY} "${PRODUCT_UNINST_KEY}"
  DeleteRegKey HKLM "${PRODUCT_DIR_REGKEY}"
  DeleteRegKey HKCR "Protector.Vault"
  DeleteRegKey HKCR ".protector"
SectionEnd
