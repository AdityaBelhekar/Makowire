; Only the files Makowire makes, by name. The folder goes only if nothing else is in it.
!macro DELETE_DATABASE FOLDER
  Delete "${FOLDER}\makowire.db"
  Delete "${FOLDER}\makowire.db-wal"
  Delete "${FOLDER}\makowire.db-shm"
  RMDir "${FOLDER}"
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    SetShellVarContext current
    ; The app registers this name when it shows its first notification.
    DeleteRegKey HKCU "Software\Classes\AppUserModelId\dev.makowire.desktop"
    ; Tauri's part of "Delete the application data" knows only the window's own files.
    ${If} $DeleteAppDataCheckboxState = 1
      !insertmacro DELETE_DATABASE "$LOCALAPPDATA\Makowire"
    ${EndIf}
  ${EndIf}
!macroend
