@echo off
REM ============================================================
REM  rollback-to-official.cmd —— 从 official-2.4.2 备份恢复官方 native
REM ============================================================
setlocal
set NATIVE=D:\SnowLuma\app\native
set BACKUP=%NATIVE%\official-2.4.2

if not exist "%BACKUP%\snowluma-win32-x64.node" ( echo 备份不存在，无法回滚 & exit /b 1 )

echo 恢复官方 native...
copy /Y "%BACKUP%\snowluma-win32-x64.node" "%NATIVE%\snowluma-win32-x64.node" >nul || ( echo node 恢复失败 & exit /b 2 )
copy /Y "%BACKUP%\snowluma-win32-x64.dll"  "%NATIVE%\snowluma-win32-x64.dll"  >nul || ( echo dll 恢复失败 & exit /b 2 )
echo 完成。重启协议端生效（Stop-ScheduledTask SnowLumaBoot / 杀 node.exe / Start-ScheduledTask）。
exit /b 0
