#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$SourceDirectory,
    [string]$ControllerCA
)
$ErrorActionPreference = 'Stop'
if (Get-Service -Name VeyrNetAgent -ErrorAction SilentlyContinue) {
    throw 'VeyrNetAgent already exists. Stop and remove it before reinstalling.'
}
$destination = Join-Path $env:ProgramFiles 'VeyrNet'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
$destItem = Get-Item -LiteralPath $destination -Force
if ($destItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'VeyrNet installation directory must not be a reparse point.'
}
# Reset inherited permissions to the standard Program Files security boundary.
& icacls.exe $destination /reset | Out-Null
if ($LASTEXITCODE) { throw 'Could not secure the VeyrNet installation directory.' }
foreach ($file in @('veyrnet-agent.exe', 'veyrnet.exe')) {
    $target = Join-Path $destination $file
    if (Test-Path -LiteralPath $target) {
        if ((Get-Item -LiteralPath $target -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Existing VeyrNet binary is a reparse point.'
        }
    }
    Copy-Item -LiteralPath (Join-Path $SourceDirectory $file) -Destination $target -Force
    & icacls.exe $target /reset | Out-Null
    if ($LASTEXITCODE) { throw 'Could not secure an installed VeyrNet binary.' }
}
$command = '"' + (Join-Path $destination 'veyrnet-agent.exe') + '"'
if ($ControllerCA) {
    $targetCA = Join-Path $destination 'controller-ca.pem'
    if (Test-Path -LiteralPath $targetCA) {
        if ((Get-Item -LiteralPath $targetCA -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Existing VeyrNet CA file is a reparse point.'
        }
    }
    Copy-Item -LiteralPath $ControllerCA -Destination $targetCA -Force
    & icacls.exe $targetCA /reset | Out-Null
    if ($LASTEXITCODE) { throw 'Could not secure the installed controller CA.' }
    $command += ' --ca "' + $targetCA + '"'
}
New-Service -Name VeyrNetAgent -BinaryPathName $command -DisplayName 'VeyrNet Agent' -StartupType Automatic | Out-Null
Start-Service -Name VeyrNetAgent
