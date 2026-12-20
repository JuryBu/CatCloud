!include LogicLib.nsh

!macro _CatCloudCheckSilentOrUpdate RESULT_VAR
  !ifdef CATCLOUD_CSU_SEQ
    !define /math _CATCLOUD_CSU_NEXT ${CATCLOUD_CSU_SEQ} + 1
    !undef CATCLOUD_CSU_SEQ
    !define CATCLOUD_CSU_SEQ ${_CATCLOUD_CSU_NEXT}
    !undef _CATCLOUD_CSU_NEXT
  !else
    !define CATCLOUD_CSU_SEQ 1
  !endif
  !define CATCLOUD_CSU_UID "${CATCLOUD_CSU_SEQ}_${__LINE__}"

  Push $1
  Push $2
  Push $3
  Push $4
  Push $5

  StrCpy ${RESULT_VAR} "0"
  ${If} ${Silent}
    StrCpy ${RESULT_VAR} "1"
  ${EndIf}

  ; Pure inline scan of `$CMDLINE` for standalone `/P` or `/UPDATE` switches (zero non-un. Function
  ; calls, 100% valid in both Section Install and Section Uninstall).
  ${If} ${RESULT_VAR} == "0"
    StrLen $1 $CMDLINE
    StrCpy $2 0
    catcloud_csu_cmd_${CATCLOUD_CSU_UID}:
    ${If} $2 >= $1
      Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
    ${EndIf}
    StrCpy $5 "0"
    ${If} $2 == 0
      StrCpy $5 "1"
    ${Else}
      IntOp $4 $2 - 1
      StrCpy $3 $CMDLINE 1 $4
      ${If} $3 == " "
        StrCpy $5 "1"
      ${ElseIf} $3 == "$\t"
        StrCpy $5 "1"
      ${ElseIf} $3 == '"'
        StrCpy $5 "1"
      ${EndIf}
    ${EndIf}
    ${If} $5 == "1"
      StrCpy $3 $CMDLINE 2 $2
      ${If} $3 == "/P"
        IntOp $4 $2 + 2
        ${If} $4 >= $1
          StrCpy ${RESULT_VAR} "1"
          Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
        ${Else}
          StrCpy $3 $CMDLINE 1 $4
          ${If} $3 == " "
            StrCpy ${RESULT_VAR} "1"
            Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
          ${ElseIf} $3 == "$\t"
            StrCpy ${RESULT_VAR} "1"
            Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
          ${ElseIf} $3 == '"'
            StrCpy ${RESULT_VAR} "1"
            Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
          ${EndIf}
        ${EndIf}
      ${EndIf}
      StrCpy $3 $CMDLINE 7 $2
      ${If} $3 == "/UPDATE"
        IntOp $4 $2 + 7
        ${If} $4 >= $1
          StrCpy ${RESULT_VAR} "1"
          Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
        ${Else}
          StrCpy $3 $CMDLINE 1 $4
          ${If} $3 == " "
            StrCpy ${RESULT_VAR} "1"
            Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
          ${ElseIf} $3 == "$\t"
            StrCpy ${RESULT_VAR} "1"
            Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
          ${ElseIf} $3 == '"'
            StrCpy ${RESULT_VAR} "1"
            Goto catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${EndIf}
    IntOp $2 $2 + 1
    Goto catcloud_csu_cmd_${CATCLOUD_CSU_UID}
    catcloud_csu_cmd_done_${CATCLOUD_CSU_UID}:
  ${EndIf}

  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  !undef CATCLOUD_CSU_UID
!macroend

!macro CatCloudGracefulShutdownRunning MODE
  !ifdef CATCLOUD_GS_SEQ
    !define /math _CATCLOUD_GS_NEXT ${CATCLOUD_GS_SEQ} + 1
    !undef CATCLOUD_GS_SEQ
    !define CATCLOUD_GS_SEQ ${_CATCLOUD_GS_NEXT}
    !undef _CATCLOUD_GS_NEXT
  !else
    !define CATCLOUD_GS_SEQ 1
  !endif
  !define CATCLOUD_GS_UID "${CATCLOUD_GS_SEQ}_${__LINE__}"

  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5

  ; Step 1: Cross-IL graceful exit signal (EVENT_MODIFY_STATE = 0x0002) for standard installed
  ; CatCloud instances (both Medium IL and UAC-elevated High IL). Never touches portable or
  ; isolated sandbox instances.
  System::Call 'kernel32::OpenEventW(i 0x0002, i 0, w "Local\CatCloud_GracefulExit_Installed_v1") p.r0'
  ${If} $0 != 0
  ${AndIf} $0 != ""
    System::Call 'kernel32::SetEvent(p r0)'
    System::Call 'kernel32::CloseHandle(p r0)'
  ${EndIf}

  ; Step 2: Poll strictly by exclusive file-open lock on `$INSTDIR\${MAINBINARYNAME}.exe`
  ; (up to 30 * 200ms = 6000ms). Never scan processes by image name or window title.
  IfFileExists "$INSTDIR\${MAINBINARYNAME}.exe" 0 catcloud_gs_done_${CATCLOUD_GS_UID}

  StrCpy $2 0
  StrCpy $4 "0"
  catcloud_gs_wait_${CATCLOUD_GS_UID}:
  IfFileExists "$INSTDIR\${MAINBINARYNAME}.exe" 0 catcloud_gs_done_${CATCLOUD_GS_UID}
  ; GENERIC_READ|GENERIC_WRITE=0xC0000000, dwShareMode=0 (exclusive), OPEN_EXISTING=3, FILE_ATTRIBUTE_NORMAL=0x80
  System::Call 'kernel32::CreateFileW(w "$INSTDIR\${MAINBINARYNAME}.exe", i 0xC0000000, i 0, p 0, i 3, i 0x80, p 0) p.r1 ?e'
  Pop $3
  ${If} $1 != -1
  ${AndIf} $1 != 0
  ${AndIf} $1 != ""
    System::Call 'kernel32::CloseHandle(p r1)'
    Goto catcloud_gs_done_${CATCLOUD_GS_UID}
  ${EndIf}
  ; ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3): target binary already gone -> proceed.
  ${If} $3 == 2
  ${OrIf} $3 == 3
    Goto catcloud_gs_done_${CATCLOUD_GS_UID}
  ${EndIf}
  ; Not ERROR_SHARING_VIOLATION (32) (e.g. read-only attribute causing ERROR_ACCESS_DENIED (5)):
  ; clear read-only attribute once and immediately retry exclusive open to avoid false positives.
  ${If} $3 != 32
  ${AndIf} $4 == "0"
    StrCpy $4 "1"
    SetFileAttributes "$INSTDIR\${MAINBINARYNAME}.exe" NORMAL
    System::Call 'kernel32::CreateFileW(w "$INSTDIR\${MAINBINARYNAME}.exe", i 0xC0000000, i 0, p 0, i 3, i 0x80, p 0) p.r1 ?e'
    Pop $3
    ${If} $1 != -1
    ${AndIf} $1 != 0
    ${AndIf} $1 != ""
      System::Call 'kernel32::CloseHandle(p r1)'
      Goto catcloud_gs_done_${CATCLOUD_GS_UID}
    ${EndIf}
    ${If} $3 == 2
    ${OrIf} $3 == 3
      Goto catcloud_gs_done_${CATCLOUD_GS_UID}
    ${EndIf}
  ${EndIf}
  ${If} $2 >= 30
    Goto catcloud_gs_locked_${CATCLOUD_GS_UID}
  ${EndIf}
  Sleep 200
  IntOp $2 $2 + 1
  Goto catcloud_gs_wait_${CATCLOUD_GS_UID}

  ; Step 3: Still locked after 6000ms -> prompt (unless silent / /P / /UPDATE) and stop safely
  ; so Tauri's CheckIfAppIsRunning never force-kills the process leaving stale proxy/TUN state.
  catcloud_gs_locked_${CATCLOUD_GS_UID}:
  !insertmacro _CatCloudCheckSilentOrUpdate $0

  ${If} $0 == "0"
    !if "${MODE}" == "UNINSTALL"
      MessageBox MB_ICONEXCLAMATION|MB_OK "检测到旧版 猫猫云梯（CatCloud）仍在运行，且在 6 秒内未能自动退出。$\r$\n$\r$\n为避免系统代理或虚拟网卡异常残留，请先右键系统托盘中的猫猫云梯图标选择「退出」，再重新运行卸载程序。"
    !else
      MessageBox MB_ICONEXCLAMATION|MB_OK "检测到旧版 猫猫云梯（CatCloud）仍在运行，且在 6 秒内未能自动退出。$\r$\n$\r$\n为避免系统代理或虚拟网卡异常残留，请先右键系统托盘中的猫猫云梯图标选择「退出」，再重新运行安装程序。"
    !endif
  ${EndIf}
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
  !if "${MODE}" == "UNINSTALL"
    ; Exit with code 1 (user cancelled) to match Tauri `installer.nsi` PageLeaveReinstall
    ; `${If} $0 = 1 Abort`, preventing a duplicate generic `$(unableToUninstall)` dialog.
    SetErrorLevel 1
    Quit
  !else
    Abort "CatCloud is still running in $INSTDIR; aborted to prevent forced termination."
  !endif

  catcloud_gs_done_${CATCLOUD_GS_UID}:
  !if "${MODE}" == "UNINSTALL"
    ; Clean up any leftover rolled-aside CLI binaries or deferred markers so uninstall never leaves
    ; an orphan `resources\cli` directory behind. If a rolled-aside binary is still held open,
    ; schedule best-effort reboot cleanup (`MOVEFILE_DELAY_UNTIL_REBOOT = 0x4`).
    ClearErrors
    SetFileAttributes "$INSTDIR\resources\cli\catcloud.exe.old" NORMAL
    Delete "$INSTDIR\resources\cli\catcloud.exe.old"
    ${If} ${FileExists} "$INSTDIR\resources\cli\catcloud.exe.old"
      StrCpy $1 "$INSTDIR\resources\cli\catcloud.exe.old"
      System::Call 'kernel32::MoveFileExW(w r1, p 0, i 0x4)'
    ${EndIf}
    SetFileAttributes "$INSTDIR\resources\cli\catcloud.exe.old2" NORMAL
    Delete "$INSTDIR\resources\cli\catcloud.exe.old2"
    ${If} ${FileExists} "$INSTDIR\resources\cli\catcloud.exe.old2"
      StrCpy $1 "$INSTDIR\resources\cli\catcloud.exe.old2"
      System::Call 'kernel32::MoveFileExW(w r1, p 0, i 0x4)'
    ${EndIf}
    Delete "$INSTDIR\resources\cli\catcloud.exe.old.*"
    Delete "$INSTDIR\resources\cli\.cli-upgrade-deferred"
    ClearErrors
  !endif
  !if "${MODE}" == "INSTALL"
    ; Step 4: Ensure bundled headless CLI (`resources\cli\catcloud.exe`) is never silently skipped
    ; by NSIS `/S` when a background watcher/script briefly holds an open handle during upgrade.
    ; Never force-kill any running CLI process or abort the upgrade: wait up to 3000ms for short
    ; locks to clear, and if still locked, atomically rename the running binary out of the way on
    ; the same NTFS volume using register-bound wide strings (immune to quotes/apostrophes in path).
    ClearErrors
    SetFileAttributes "$INSTDIR\resources\cli\catcloud.exe.old" NORMAL
    Delete "$INSTDIR\resources\cli\catcloud.exe.old"
    SetFileAttributes "$INSTDIR\resources\cli\catcloud.exe.old2" NORMAL
    Delete "$INSTDIR\resources\cli\catcloud.exe.old2"
    Delete "$INSTDIR\resources\cli\catcloud.exe.old.*"
    Delete "$INSTDIR\resources\cli\.cli-upgrade-deferred"
    ClearErrors
    StrCpy $0 "$INSTDIR\resources\cli\catcloud.exe"
    StrCpy $1 ""
    StrCpy $5 0
    IfFileExists $0 0 catcloud_gs_cli_done_${CATCLOUD_GS_UID}
      StrCpy $2 0
      StrCpy $4 "0"
      catcloud_gs_cli_wait_${CATCLOUD_GS_UID}:
      IfFileExists $0 0 catcloud_gs_cli_done_${CATCLOUD_GS_UID}
      System::Call 'kernel32::CreateFileW(w r0, i 0xC0000000, i 0, p 0, i 3, i 0x80, p 0) p.r1 ?e'
      Pop $3
      ${If} $1 != -1
      ${AndIf} $1 != 0
      ${AndIf} $1 != ""
        System::Call 'kernel32::CloseHandle(p r1)'
        Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
      ${EndIf}
      ${If} $3 == 2
      ${OrIf} $3 == 3
        Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
      ${EndIf}
      ${If} $3 != 32
      ${AndIf} $4 == "0"
        StrCpy $4 "1"
        SetFileAttributes $0 NORMAL
        ClearErrors
        System::Call 'kernel32::CreateFileW(w r0, i 0xC0000000, i 0, p 0, i 3, i 0x80, p 0) p.r1 ?e'
        Pop $3
        ${If} $1 != -1
        ${AndIf} $1 != 0
        ${AndIf} $1 != ""
          System::Call 'kernel32::CloseHandle(p r1)'
          Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
        ${EndIf}
        ${If} $3 == 2
        ${OrIf} $3 == 3
          Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
        ${EndIf}
      ${EndIf}
      ${If} $2 >= 15
        ; Still locked after 3000ms -> clear read-only flags and rename out of the way
        ; (`MOVEFILE_REPLACE_EXISTING = 0x1`) with up to 3 target names, then schedule best-effort
        ; reboot cleanup (`MOVEFILE_DELAY_UNTIL_REBOOT = 0x4`).
        SetFileAttributes $0 NORMAL
        SetFileAttributes "$INSTDIR\resources\cli\catcloud.exe.old" NORMAL
        SetFileAttributes "$INSTDIR\resources\cli\catcloud.exe.old2" NORMAL
        ClearErrors
        StrCpy $1 "$INSTDIR\resources\cli\catcloud.exe.old"
        StrCpy $5 0
        System::Call 'kernel32::MoveFileExW(w r0, w r1, i 0x1) i.r5 ?e'
        Pop $3
        ${If} $5 != 0
        ${AndIf} $5 != ""
          System::Call 'kernel32::MoveFileExW(w r1, p 0, i 0x4)'
          Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
        ${EndIf}
        StrCpy $1 "$INSTDIR\resources\cli\catcloud.exe.old2"
        StrCpy $5 0
        System::Call 'kernel32::MoveFileExW(w r0, w r1, i 0x1) i.r5 ?e'
        Pop $3
        ${If} $5 != 0
        ${AndIf} $5 != ""
          System::Call 'kernel32::MoveFileExW(w r1, p 0, i 0x4)'
          Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
        ${EndIf}
        System::Call 'kernel32::GetTickCount() i.r4'
        StrCpy $1 "$INSTDIR\resources\cli\catcloud.exe.old.$4"
        StrCpy $5 0
        System::Call 'kernel32::MoveFileExW(w r0, w r1, i 0x1) i.r5 ?e'
        Pop $3
        ${If} $5 != 0
        ${AndIf} $5 != ""
          System::Call 'kernel32::MoveFileExW(w r1, p 0, i 0x4)'
        ${Else}
          DetailPrint "Warning: bundled CLI remained locked after 3000ms and 3 rename attempts (Win32 error $3); CLI upgrade deferred."
          ClearErrors
          FileOpen $4 "$INSTDIR\resources\cli\.cli-upgrade-deferred" w
          ${IfNot} ${Errors}
            FileWrite $4 "locked_win32_error=$3$\r$\n"
            FileClose $4
          ${Else}
            DetailPrint "Warning: failed to persist .cli-upgrade-deferred marker under $INSTDIR\resources\cli."
          ${EndIf}
        ${EndIf}
        Goto catcloud_gs_cli_done_${CATCLOUD_GS_UID}
      ${EndIf}
      Sleep 200
      IntOp $2 $2 + 1
      Goto catcloud_gs_cli_wait_${CATCLOUD_GS_UID}
    catcloud_gs_cli_done_${CATCLOUD_GS_UID}:
    ClearErrors
  !endif
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
  !undef CATCLOUD_GS_UID
!macroend

!macro CatCloudUninstallHelperService
  !ifdef CATCLOUD_UHS_SEQ
    !define /math _CATCLOUD_UHS_NEXT ${CATCLOUD_UHS_SEQ} + 1
    !undef CATCLOUD_UHS_SEQ
    !define CATCLOUD_UHS_SEQ ${_CATCLOUD_UHS_NEXT}
    !undef _CATCLOUD_UHS_NEXT
  !else
    !define CATCLOUD_UHS_SEQ 1
  !endif
  !define CATCLOUD_UHS_UID "${CATCLOUD_UHS_SEQ}_${__LINE__}"

  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $R0

  ; Skip helper service removal during silent uninstall or in-place upgrade (/S, /UPDATE, /P)
  ; so auto-update preserves the user's already-authorized CatCloudHelperService without prompting.
  !insertmacro _CatCloudCheckSilentOrUpdate $0
  ${If} $0 != "0"
    Goto catcloud_uhs_done_${CATCLOUD_UHS_UID}
  ${EndIf}

  ; Resolve %ProgramData% via environment variable (falling back to all-users AppData if unset).
  ClearErrors
  ReadEnvStr $R0 "ProgramData"
  ClearErrors
  ${If} $R0 == ""
    SetShellVarContext all
    StrCpy $R0 $APPDATA
    SetShellVarContext current
  ${EndIf}
  ${If} $R0 == ""
    Goto catcloud_uhs_done_${CATCLOUD_UHS_UID}
  ${EndIf}

  ; Normalize optional trailing backslash.
  StrCpy $1 $R0 1 -1
  ${If} $1 == "\"
    StrCpy $R0 $R0 -1
  ${EndIf}
  ${If} $R0 == ""
    Goto catcloud_uhs_done_${CATCLOUD_UHS_UID}
  ${EndIf}

  ; Only prompt UAC when the helper service is actually installed under %ProgramData%.
  StrCpy $1 "$R0\CatCloud\service\catcloud-service.exe"
  IfFileExists "$1" 0 catcloud_uhs_done_${CATCLOUD_UHS_UID}

  ; Prefer invoking the bundled helper binary from $INSTDIR so `%ProgramData%\CatCloud\service`
  ; is not self-locked and can be removed completely (falling back to the installed copy if absent).
  IfFileExists "$INSTDIR\resources\service\catcloud-service.exe" 0 +2
    StrCpy $1 "$INSTDIR\resources\service\catcloud-service.exe"

  ; Allocate 32-bit Unicode SHELLEXECUTEINFOW (15 x 4-byte fields = 60 bytes):
  ; cbSize(60), fMask(SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC=0x140), hwnd($HWNDPARENT),
  ; lpVerb("runas"), lpFile($1), lpParameters("--uninstall"), lpDirectory(0), nShow(SW_HIDE=0),
  ; hInstApp(0), lpIDList(0), lpClass(0), hkeyClass(0), dwHotKey(0), hMonitor(0), hProcess(0).
  System::Call '*(i 60, i 0x140, p $HWNDPARENT, w "runas", w r1, w "--uninstall", p 0, i 0, p 0, p 0, p 0, p 0, i 0, p 0, p 0) p.r2'
  ${If} $2 != 0
  ${AndIf} $2 != ""
    System::Call 'shell32::ShellExecuteExW(p r2) i.r3'
    ${If} $3 != 0
    ${AndIf} $3 != ""
      ; Extract hProcess (15th field, offset 56) and wait synchronously up to 15s.
      System::Call '*$2(i, i, p, p, p, p, p, i, p, p, p, p, i, p, p.r4)'
      ${If} $4 != 0
      ${AndIf} $4 != -1
      ${AndIf} $4 != ""
        System::Call 'kernel32::WaitForSingleObject(p r4, i 15000)'
        System::Call 'kernel32::CloseHandle(p r4)'
      ${EndIf}
    ${EndIf}
    ; Free allocated wide-string buffers (lpVerb, lpFile, lpParameters) and the struct block.
    System::Call '*$2(i, i, p, p.r3, p.r4, p.r5)'
    ${If} $3 != 0
    ${AndIf} $3 != ""
      System::Free $3
    ${EndIf}
    ${If} $4 != 0
    ${AndIf} $4 != ""
      System::Free $4
    ${EndIf}
    ${If} $5 != 0
    ${AndIf} $5 != ""
      System::Free $5
    ${EndIf}
    System::Free $2
  ${EndIf}

  catcloud_uhs_done_${CATCLOUD_UHS_UID}:
  Pop $R0
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
  !undef CATCLOUD_UHS_UID
!macroend

!macro CatCloudEnsureLanSyncFirewallRule
  ; Best-effort silent LocalSubnet TCP inbound allow rule for LAN device sync.
  ; Succeeds automatically when installed with administrator privileges; silently no-ops
  ; under per-user non-elevated installs without blocking setup or prompting UAC.
  ; Scoped strictly by `program="$INSTDIR\${MAINBINARYNAME}.exe"` so side-by-side portable
  ; rules on the same machine are never disturbed.
  Push $0
  Push $1
  nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="CatCloud LAN Sync" program="$INSTDIR\${MAINBINARYNAME}.exe"'
  Pop $0
  Pop $1
  nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="CatCloud LAN Sync" dir=in action=allow protocol=TCP remoteip=localsubnet profile=any program="$INSTDIR\${MAINBINARYNAME}.exe"'
  Pop $0
  Pop $1
  Pop $1
  Pop $0
!macroend

!macro CatCloudRemoveLanSyncFirewallRule
  Push $0
  Push $1
  !insertmacro _CatCloudCheckSilentOrUpdate $0
  ${If} $0 == "0"
    nsExec::ExecToStack '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="CatCloud LAN Sync" program="$INSTDIR\${MAINBINARYNAME}.exe"'
    Pop $0
    Pop $1
  ${EndIf}
  Pop $1
  Pop $0
!macroend