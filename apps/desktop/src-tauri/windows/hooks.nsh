; Explorer right-click menu for the per-user NSIS installer. The PowerShell scripts in
; packaging\windows are the only code that writes or removes the entries; these hooks
; only decide when to run them. A reinstall or update keeps the menu off when the user
; turned it off in Dandi's settings (-SkipIfDisabled).

!macro NSIS_HOOK_POSTINSTALL
  Push $R9
  StrCpy $R9 "en"
  StrCmp $LANGUAGE 1042 0 +2
    StrCpy $R9 "ko"
  StrCmp $LANGUAGE 1041 0 +2
    StrCpy $R9 "ja"
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\packaging\windows\install-context-menu.ps1" -DandiBin "$INSTDIR\dandi.exe" -DesktopBin "$INSTDIR\${MAINBINARYNAME}.exe" -Language $R9 -SkipIfDisabled'
  Pop $R9 ; exit code: a failed registration must not fail the install
  Pop $R9
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  Push $R9
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\packaging\windows\uninstall-context-menu.ps1"'
  Pop $R9 ; exit code
  Pop $R9
!macroend
