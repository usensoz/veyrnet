#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$agent = Get-CimInstance Win32_Service -Filter "Name='VeyrNetAgent'"
if ($agent) {
    $expected = '"' + (Join-Path $env:ProgramFiles 'VeyrNet\veyrnet-agent.exe') + '"'
    $expectedCA = $expected + ' --ca "' + (Join-Path $env:ProgramFiles 'VeyrNet\controller-ca.pem') + '"'
    if ($agent.PathName -ne $expected -and $agent.PathName -ne $expectedCA) {
        throw 'VeyrNetAgent points outside the installation path.'
    }
    Stop-Service -Name VeyrNetAgent
    & sc.exe delete VeyrNetAgent
    if ($LASTEXITCODE) { throw 'Could not delete VeyrNetAgent.' }
}
$root = Join-Path $env:ProgramData 'VeyrNet\agent'
$ownerFile = Join-Path $root 'tunnel-owner'
foreach ($path in @((Split-Path $root), $root, $ownerFile)) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Veyrnet state path is a reparse point.'
    }
}
$tunnel = Get-CimInstance Win32_Service | Where-Object Name -eq 'WireGuardTunnel$veyrnet0'
if ($tunnel -and (Test-Path -LiteralPath $ownerFile)) {
    $owner = (Get-Content -LiteralPath $ownerFile -Raw).Trim()
    if ($owner -match '^[A-Za-z0-9_-]{43}$') {
        $wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
        $conf = Join-Path (Join-Path $root $owner) 'veyrnet0.conf'
        $expected = '"' + $wg + '" /tunnelservice "' + $conf + '"'
        if ($tunnel.PathName -eq $expected) {
            Stop-Service -Name 'WireGuardTunnel$veyrnet0'
            & sc.exe delete 'WireGuardTunnel$veyrnet0'
            if ($LASTEXITCODE) { throw 'Could not delete the VeyrNet tunnel service.' }
        }
    }
}
