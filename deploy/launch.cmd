@echo off
REM SnowLuma launcher: stdout log archived instead of truncated (P0-4).
REM index.mjs writes its own rotating logs; this file only captures stdout/stderr.
REM When snowluma.log reaches 5MB, move it to logs\stdout-<timestamp>.log and keep 7 days.
setlocal
set "LOG=D:\SnowLuma\snowluma.log"
set "LOGDIR=D:\SnowLuma\logs"
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
if exist "%LOG%" (
  for %%A in ("%LOG%") do if %%~zA GEQ 5242880 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Move-Item -LiteralPath '%LOG%' -Destination (Join-Path '%LOGDIR%' ('stdout-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')) -Force; Get-ChildItem '%LOGDIR%' -Filter 'stdout-*.log' | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } | Remove-Item -Force -ErrorAction SilentlyContinue"
  )
)
"D:\SnowLuma\app\node.exe" "D:\SnowLuma\app\index.mjs" >> "%LOG%" 2>&1
