$ErrorActionPreference = 'Stop'
$native = 'D:\SnowLuma\app\native\snowluma-win32-x64.dll'
$backup = 'D:\SnowLuma\app\native\snowluma-win32-x64.official-backup-20261213.dll'
$ours   = 'D:\SnowLuma-v2\native\hook_dll\qq_hook_v2.dll'

if (-not (Test-Path $backup)) { Copy-Item $native $backup -Force; 'backup created' }
else { 'backup exists' }

'stop SnowLuma'
Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
    Where-Object { $_.CommandLine -like '*D:\SnowLuma\app*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 3

'stop QQ'
Stop-Process -Name QQ -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 5

'copy our dll'
Copy-Item $ours $native -Force
Get-Item $native | Select-Object Length, LastWriteTime

'start QQ'
Start-Process explorer.exe 'D:\233-offload\qq937-full\Files\QQ.exe'
Start-Sleep -Seconds 22

'start SnowLuma'
Start-Process explorer.exe '"D:\SnowLuma\start-hidden.vbs"'
Start-Sleep -Seconds 25

'recent guard log'
if (Test-Path 'D:\SnowLuma-v2\test\crash-guard.log') { Get-Content 'D:\SnowLuma-v2\test\crash-guard.log' -Tail 15 }
