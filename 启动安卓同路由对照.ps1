# 将已连接安卓设备的回环端口转发给 Windows，复用当前 Mihomo HTTP 代理入口。
param([string]$Device = '127.0.0.1:16384')
$ErrorActionPreference = 'Stop'
$adb = Join-Path $PSScriptRoot '构建\android-sdk\platform-tools\adb.exe'
if (!(Test-Path -LiteralPath $adb)) {
    $adb = (Get-Command adb -ErrorAction Stop).Source
}
$proxy = (& $adb -s $Device shell settings get global http_proxy | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $proxy -notmatch '^(?<address>[0-9.]+):(?<port>[0-9]+)$') {
    throw '未读到安卓系统 HTTP 代理。先把安卓代理设置为此 Windows 的 Mihomo 地址。'
}
$address = $Matches.address
$port = [int]$Matches.port
if ($address -notin (Get-NetIPAddress -AddressFamily IPv4).IPAddress) {
    throw '安卓代理地址不是本机 Windows 地址。'
}
$listeners = @(Get-NetTCPConnection -State Listen -LocalPort $port)
$owners = @($listeners | ForEach-Object { (Get-Process -Id $_.OwningProcess).ProcessName })
if (!($owners -match 'mihomo|clash')) {
    throw '本机对应端口没有 Mihomo／Clash 监听。'
}
& $adb -s $Device reverse tcp:18764 tcp:18764
if ($LASTEXITCODE -ne 0) { throw '无法建立 ADB 转发。' }
py -3.13 -B (Join-Path $PSScriptRoot 'android_route_bridge.py') --android-proxy $proxy
