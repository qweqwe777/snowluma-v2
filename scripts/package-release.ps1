# SnowLuma v2 发版打包脚本
# 用法：
#   pwsh -File scripts\package-release.ps1 -Version 2.4.5
#   pwsh -File scripts\package-release.ps1 -Version 2.4.5 -Publish
# 说明：按 app\release.json 的 entries 打包，自动剔除 native 下的历史备份，
#       校验产物内含 release.json 且 version/target 与入参一致，输出 size + sha256。

param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$AppRoot = 'D:\SnowLuma\app',
    [string]$OutDir = 'D:\SnowLuma-v2\dist',
    [string]$Repo = 'qweqwe777/snowluma-v2',
    [switch]$Publish,
    [switch]$SkipAppVersionCheck
)

$ErrorActionPreference = 'Stop'
$enc = New-Object System.Text.UTF8Encoding($false)

function Fail($msg) { Write-Host "[FAIL] $msg" -ForegroundColor Red; exit 1 }

# 1. 版本号合法性（必须是 x.y.z，不带 v 前缀、不带预发布后缀）
if ($Version -notmatch '^\d+\.\d+\.\d+$') { Fail "版本号必须是 x.y.z：$Version" }

$manifestPath = Join-Path $AppRoot 'release.json'
if (-not (Test-Path $manifestPath)) { Fail "找不到 $manifestPath" }
$manifest = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

# 2. 源目录自身的版本必须已经改好，避免打出内容与 tag 不一致的包
$appPkg = Get-Content (Join-Path $AppRoot 'package.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $SkipAppVersionCheck) {
    if ($appPkg.version -ne $Version) { Fail "app\package.json 版本是 $($appPkg.version)，不是 $Version；请先改版本再打包（或加 -SkipAppVersionCheck）" }
    if ($manifest.version -ne $Version) { Fail "app\release.json 版本是 $($manifest.version)，不是 $Version" }
}

$target = $manifest.target
if (-not $target) { Fail 'release.json 缺少 target' }
$entries = @($manifest.entries)
if ($entries.Count -eq 0) { Fail 'release.json 缺少 entries' }

# 3. 暂存目录
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$stage = Join-Path $env:TEMP "snowluma-pkg-$stamp"
$payload = Join-Path $stage 'payload'
New-Item -ItemType Directory -Force -Path $payload | Out-Null

try {
    foreach ($entry in $entries) {
        $src = Join-Path $AppRoot $entry
        if (-not (Test-Path $src)) { Fail "entry 不存在：$entry" }
        Copy-Item -LiteralPath $src -Destination (Join-Path $payload $entry) -Recurse -Force
    }

    # 4. 剔除历史备份/调试产物，避免把 .old-*、official-*、pre-v2* 打进包里
    $nativeDir = Join-Path $payload 'native'
    if (Test-Path $nativeDir) {
        Get-ChildItem $nativeDir -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '\.old-|\.bak-|official-backup' } |
            Remove-Item -Force
        Get-ChildItem $nativeDir -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^official-|^pre-v2' } |
            Remove-Item -Recurse -Force
    }
    Get-ChildItem $payload -Recurse -File -Filter '*.log' | Remove-Item -Force -ErrorAction SilentlyContinue

    # 5. 产物 manifest 必须与 tag 一致
    $payloadManifestPath = Join-Path $payload 'release.json'
    $payloadManifest = Get-Content $payloadManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($payloadManifest.version -ne $Version) { Fail "payload 内 release.json 版本是 $($payloadManifest.version)，不是 $Version" }
    if ($payloadManifest.target -ne $target) { Fail "payload 内 target 是 $($payloadManifest.target)，不是 $target" }

    # 6. 压缩
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $zipName = "SnowLuma-v$Version-$($target.Replace('win32','win'))-lite.zip"
    $zipPath = Join-Path $OutDir $zipName
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Compress-Archive -Path (Join-Path $payload '*') -DestinationPath $zipPath -CompressionLevel Optimal

    # 7. 自检：能打开、顶层含 release.json、条目数合理
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $names = $archive.Entries | ForEach-Object { $_.FullName }
        if (-not ($names -contains 'release.json')) { Fail 'zip 顶层缺少 release.json' }
        if ($names -match '\.old-|official-|pre-v2') { Fail 'zip 里仍含备份文件，检查剔除规则' }
        $count = $archive.Entries.Count
    } finally { $archive.Dispose() }

    $hash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
    $size = (Get-Item $zipPath).Length

    Write-Host ''
    Write-Host "[OK] 打包完成" -ForegroundColor Green
    Write-Host "  zip     : $zipPath"
    Write-Host "  size    : $size bytes"
    Write-Host "  sha256  : $hash"
    Write-Host "  entries : $count"
    Write-Host ''
    Write-Host "下一步（任选其一）："
    Write-Host "  手动发布：gh release create v$Version `"$zipPath`" -R $Repo --target main --title `"SnowLuma v$Version`" --notes `"<填写说明>`""
    Write-Host "  自动发布：pwsh -File scripts\package-release.ps1 -Version $Version -Publish"

    if ($Publish) {
        $existing = gh release view "v$Version" -R $Repo 2>$null
        if ($LASTEXITCODE -eq 0) { Fail "Release v$Version 已存在，先删除或换版本号" }
        gh release create "v$Version" $zipPath -R $Repo --target main --title "SnowLuma v$Version" --notes "SnowLuma v$Version（自建 v2 分支发行包）"
        if ($LASTEXITCODE -ne 0) { Fail 'gh release create 失败' }
        Write-Host "[OK] Release v$Version 已发布" -ForegroundColor Green
    }
} finally {
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
}
