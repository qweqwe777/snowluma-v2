@echo off
REM ============================================================
REM  switch-to-v2.cmd —— 把 SnowLuma 面板的 native 层换成 v2
REM
REM  前提：v2 的 hook DLL 已具备完整能力（登录握手 + SSO 收发）。
REM        当前 v2 缺 SSO 发包 → 不要在生产上跑本脚本！
REM  用法：switch-to-v2.cmd [--force]
REM        无 --force 时会做能力检查，缺能力直接拒绝。
REM ============================================================
setlocal
set APP=D:\SnowLuma\app
set NATIVE=%APP%\native
set BACKUP=%NATIVE%\official-2.4.2
set V2=D:\SnowLuma-v2\native

echo [1/5] 检查 v2 产物...
if not exist "%V2%\snowluma-v2-win32-x64.node" ( echo 缺 v2 注入器 & exit /b 1 )
if not exist "%V2%\hook_dll\qq_hook_v2.dll"     ( echo 缺 v2 hook DLL & exit /b 1 )

echo [2/5] 检查 v2 能力（SSO 发包是否已实现）...
findstr /C:"0x7788b0" "%V2%\hook_dll\qq_hook_v2.c" >nul 2>&1
if errorlevel 1 (
  if /I not "%1"=="--force" (
    echo [拒绝] v2 hook DLL 尚未实现 SSO 发包（0x7788b0），硬换会导致账号无法上线。
    echo        确认要在测试环境试装请加 --force。
    exit /b 2
  )
  echo [警告] 强制继续（--force）
)

echo [3/5] 备份官方 native → %BACKUP%
if not exist "%BACKUP%" mkdir "%BACKUP%"
if not exist "%BACKUP%\snowluma-win32-x64.node" copy /Y "%NATIVE%\snowluma-win32-x64.node" "%BACKUP%\" >nul
if not exist "%BACKUP%\snowluma-win32-x64.dll"  copy /Y "%NATIVE%\snowluma-win32-x64.dll"  "%BACKUP%\" >nul
echo   备份完成（已存在则跳过）

echo [4/5] 替换为 v2 同名文件（index.mjs 按文件名查找，零改动）
copy /Y "%V2%\snowluma-v2-win32-x64.node" "%NATIVE%\snowluma-win32-x64.node" >nul || ( echo 复制 node 失败 & exit /b 3 )
copy /Y "%V2%\hook_dll\qq_hook_v2.dll"     "%NATIVE%\snowluma-win32-x64.dll"  >nul || ( echo 复制 dll 失败 & exit /b 3 )

echo [5/5] 完成。重启协议端生效：
echo   Stop-ScheduledTask SnowLumaBoot
echo   杀 node.exe（命令行含 SnowLuma）
echo   Start-ScheduledTask SnowLumaBoot
echo.
echo 验收：面板 5099 在线 / 双账号 / audit-endpoint 全绿 / 采集落后 ^< 1 分钟
echo 回滚：rollback-to-official.cmd
exit /b 0
