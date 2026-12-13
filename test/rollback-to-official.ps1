$ErrorActionPreference = 'Stop'
$native = 'D:\SnowLuma\app\native\snowluma-win32-x64.dll'
$backup = 'D:\SnowLuma\app\native\snowluma-win32-x64.official-backup-20261213.dll'
if (-not (Test-Path $backup)) { throw 'no backup found' }

'stop SnowLuma'
Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
    Where-Object { $_.CommandLine -like '*D:\SnowLuma\app*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 3

'stop QQ'
Stop-Process -Name QQ -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 5

'restore official dll'
Copy-Item $backup $native -Force
Get-Item $native | Select-Object Length, LastWriteTime

'start QQ'
Start-Process explorer.exe 'D:\233-offload\qq937-full\Files\QQ.exe'
Start-Sleep -Seconds 22

'start SnowLuma'
Start-Process explorer.exe '"D:\SnowLuma\start-hidden.vbs"'
Start-Sleep -Seconds 25
'rollback done'
