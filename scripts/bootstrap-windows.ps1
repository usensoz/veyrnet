[CmdletBinding()]
param([switch]$Package, [switch]$CheckOnly)

$ErrorActionPreference = 'Stop'

function Find-Tool($name, $fallback) {
    $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }
    foreach ($path in $fallback) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
}

$tools = @(
    @{ Name = 'git.exe'; Id = 'Git.Git'; Path = @("$env:ProgramFiles\Git\cmd\git.exe"); Version = @('--version') }
    @{ Name = 'go.exe'; Id = 'GoLang.Go'; Path = @("$env:ProgramFiles\Go\bin\go.exe"); Version = @('version') }
    @{ Name = 'gh.exe'; Id = 'GitHub.cli'; Path = @("$env:ProgramFiles\GitHub CLI\gh.exe"); Version = @('--version') }
    @{ Name = 'wg.exe'; Id = 'WireGuard.WireGuard'; Path = @("$env:ProgramFiles\WireGuard\wg.exe"); Version = @('--version') }
)
if ($Package) {
    $tools += @{ Name = 'ISCC.exe'; Id = 'JRSoftware.InnoSetup'; Path = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"); Version = @() }
}

foreach ($tool in $tools) {
    $path = Find-Tool $tool.Name $tool.Path
    if (!$path) {
        if ($CheckOnly) { Write-Warning "$($tool.Name) is missing"; continue }
        if (!(Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'Install Microsoft App Installer to obtain WinGet.' }
        $arguments = @('--id', $tool.Id, '--exact', '--source', 'winget', '--accept-source-agreements')
        & winget.exe search @arguments
        if ($LASTEXITCODE) { throw "WinGet search failed for $($tool.Id): $LASTEXITCODE" }
        & winget.exe show @arguments
        if ($LASTEXITCODE) { throw "WinGet show failed for $($tool.Id): $LASTEXITCODE" }
        & winget.exe install @arguments --accept-package-agreements
        if ($LASTEXITCODE) { throw "WinGet installation failed for $($tool.Id): $LASTEXITCODE" }
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $env:Path = "$env:Path;$machinePath;$userPath"
        $path = Find-Tool $tool.Name $tool.Path
        if (!$path) { throw "Installed $($tool.Id) but could not locate $($tool.Name)." }
    }
    Write-Host "$($tool.Name) at $path"
    $versionArguments = $tool.Version
    if ($versionArguments.Count) {
        & $path @versionArguments
        if ($LASTEXITCODE) { throw "Version check failed for $($tool.Name)." }
    } else {
        Write-Host (Get-Item -LiteralPath $path).VersionInfo.ProductVersion
    }
}

Write-Host "PowerShell $($PSVersionTable.PSVersion)"
foreach ($name in 'node.exe', 'npm.cmd', 'winget.exe', 'docker.exe', 'rustc.exe', 'cargo.exe', 'wsl.exe') {
    if (Get-Command $name -ErrorAction SilentlyContinue) { & $name --version }
}
if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
    (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)) {
    Write-Warning 'Windows reports a pending reboot.'
}
