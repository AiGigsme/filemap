; FileMap Windows installer (NSIS). Paths are relative to this script's
; directory (packaging/), so the exe lives at ..\target\release\filemap.exe.
Name "FileMap"
OutFile "FileMap-Windows-Setup.exe"
InstallDir "$PROGRAMFILES\FileMap"
RequestExecutionLevel admin
ShowInstDetails show

Page directory
Page instfiles

Section "FileMap"
    SetOutPath "$INSTDIR"
    File "..\target\release\filemap.exe"
    File "..\README.md"
    CreateDirectory "$SMPROGRAMS\FileMap"
    CreateShortcut "$SMPROGRAMS\FileMap\FileMap.lnk" "$INSTDIR\filemap.exe"
    CreateShortcut "$DESKTOP\FileMap.lnk" "$INSTDIR\filemap.exe"
    WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
    Delete "$DESKTOP\FileMap.lnk"
    Delete "$SMPROGRAMS\FileMap\FileMap.lnk"
    RMDir "$SMPROGRAMS\FileMap"
    Delete "$INSTDIR\filemap.exe"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
SectionEnd
