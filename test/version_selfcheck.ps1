<#
.SYNOPSIS
    SnowLuma v2 版本迁移自检：离线定位 wrapper.node 的两个关键函数，并与运行期 hook 地址对齐。

.DESCRIPTION
    换 QQ 版本后先跑这个：
      1) 离线（纯读文件）定位 recv 函数 RVA（字符串锚点）与 send 函数 RVA（44B 特征）；
      2) 取当前 QQ 主进程里 wrapper.node 的基址，算出应该 hook 的绝对地址；
      3) 与 crash-guard.log 里实际装上的 recvhook/sendhook target 比对。
    三项全 MATCH 才算这个版本可用；任一 FAIL 就不要替换生产 DLL，先重新定位。

.EXAMPLE
    powershell -File D:\SnowLuma-v2\test\version_selfcheck.ps1
#>
param(
    [string]$WrapperPath = "D:\233-offload\qq937-full\Files\versions\9.9.38-55173\resources\app\wrapper.node",
    [string]$GuardLog = "D:\SnowLuma-v2\test\crash-guard.log"
)

$ErrorActionPreference = "Stop"
$locator = "D:\SnowLuma-v2\test\locate_targets.py"

Write-Output "== 1) 离线定位 =="
$out = & python $locator $WrapperPath 2>&1
$out | ForEach-Object { Write-Output $_ }
$recvRva = $null; $sendRva = $null
foreach ($line in $out) {
    if ($line -match '\[recv\] function rva:\s*0x([0-9A-Fa-f]+)') { $recvRva = [Convert]::ToUInt64($matches[1], 16) }
    if ($line -match '\[send\] function rva:\s*0x([0-9A-Fa-f]+)') { $sendRva = [Convert]::ToUInt64($matches[1], 16) }
}
if (-not $recvRva -or -not $sendRva) {
    Write-Output "离线定位失败：recv=$recvRva send=$sendRva —— 该版本收包/发包入口已变，必须先重新定位再迁移。"
    exit 2
}

Write-Output "`n== 2) 运行期基址 =="
$main = Get-CimInstance Win32_Process -Filter "Name='QQ.exe'" | ForEach-Object {
    $pp = (Get-Process -Id $_.ParentProcessId -ErrorAction SilentlyContinue).ProcessName
    if ($pp -ne 'QQ') { $_.ProcessId }
} | Select-Object -First 1
if (-not $main) {
    Write-Output "没找到 QQ 主进程（QQ 没开？），只做离线定位。"
    Write-Output ("recv_rva=0x{0:X}  send_rva=0x{1:X}" -f $recvRva, $sendRva)
    exit 0
}
$proc = Get-Process -Id $main
$wrap = $proc.Modules | Where-Object { $_.ModuleName -eq 'wrapper.node' } | Select-Object -First 1
if (-not $wrap) {
    Write-Output "QQ 主进程 $main 里没有 wrapper.node，跳过比对。"
    Write-Output ("recv_rva=0x{0:X}  send_rva=0x{1:X}" -f $recvRva, $sendRva)
    exit 0
}
$base = [uint64]([int64]$wrap.BaseAddress.ToInt64())
Write-Output ("QQ 主进程 PID={0}  wrapper 基址=0x{1:X}  大小={2:N0}" -f $main, $base, $wrap.ModuleMemorySize)

Write-Output "`n== 3) 与运行期实际 hook 地址比对 =="
$recvTarget = $null; $sendTarget = $null
if (Test-Path $GuardLog) {
    Get-Content $GuardLog | ForEach-Object {
        if ($_ -match 'recvhook:\s*installed target=([0-9A-Fa-f]+)') { $recvTarget = [Convert]::ToUInt64($matches[1], 16) }
        if ($_ -match 'sendhook:\s*installed target=([0-9A-Fa-f]+)') { $sendTarget = [Convert]::ToUInt64($matches[1], 16) }
    }
}
$rows = @(
    [pscustomobject]@{ 项='recv'; 离线RVA=('0x{0:X}' -f $recvRva); 期望绝对=('0x{0:X}' -f ($base + $recvRva)); 实际=($(if($recvTarget){'0x{0:X}' -f $recvTarget}else{'—'})); 结论=$(if($recvTarget -and $recvTarget -eq ($base+$recvRva)){'MATCH'}elseif($recvTarget){'MISMATCH'}else{'NO_LOG'}) }
    [pscustomobject]@{ 项='send'; 离线RVA=('0x{0:X}' -f $sendRva); 期望绝对=('0x{0:X}' -f ($base + $sendRva)); 实际=($(if($sendTarget){'0x{0:X}' -f $sendTarget}else{'—'})); 结论=$(if($sendTarget -and $sendTarget -eq ($base+$sendRva)){'MATCH'}elseif($sendTarget){'MISMATCH'}else{'NO_LOG'}) }
)
$rows | Format-Table -AutoSize | Out-String | Write-Output

Write-Output "== 4) 注入器健康校验（injector-health.log） =="
$hl = "D:\SnowLuma-v2\test\injector-health.log"
if (Test-Path $hl) {
    $last = Get-Content $hl -Tail 1
    Write-Output $last
    if ($last -match 'PASS') { Write-Output "HEALTH=PASS（最后一次注入 recv+send 均就绪）" }
    elseif ($last -match 'FAIL') { Write-Output "HEALTH=FAIL（注入成功但 hook 未就绪 —— 该版本不支持，按 §12.6 回滚）" }
    else { Write-Output "HEALTH=UNKNOWN（没有 health 事件，DLL 可能没跑起来）" }
} else {
    Write-Output "HEALTH=NO_LOG（还没发生过一次真实注入；重启 QQ 后再看）"
}

$bad = @($rows | Where-Object { $_.结论 -ne 'MATCH' })
if ($bad.Count -eq 0) {
    Write-Output "VERCHECK=PASS：该版本可迁移（离线定位与运行期 hook 一致）。"
    exit 0
} else {
    Write-Output "VERCHECK=CHECK：存在未对上项，重跑一次注入后再比对；若仍 MISMATCH 说明定位规则需要更新。"
    exit 1
}
