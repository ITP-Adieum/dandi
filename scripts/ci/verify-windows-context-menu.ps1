#Requires -Version 7
<#
.SYNOPSIS
    CI-only end-to-end check of the Explorer right-click menu for the NSIS and MSI installers.
.DESCRIPTION
    Silently installs each installer, checks the HKCU verbs it registered, uninstalls it and
    checks that no Dandi key (and no parent key created for one) is left behind. Also checks
    that a reinstall respects "off" / the recorded language in the desktop app's state file.
    It writes to the real HKCU and installs software, so it refuses to run outside CI.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$NsisInstaller,
    [Parameter(Mandatory = $true)][string]$MsiInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:CI -ne "true") {
    throw "verify-windows-context-menu.ps1 changes HKCU and installs Dandi; it only runs on CI runners."
}

$Classes = "HKCU:\Software\Classes"
$Extensions = @(".zip", ".7z", ".rar", ".z01", ".001", ".tar", ".tgz", ".gz", ".zst", ".bz2", ".xz", ".tzst", ".tbz2", ".txz")
$StateDir = Join-Path $env:APPDATA "com.itp-adieum.dandi"
$StateFile = Join-Path $StateDir "context-menu.state"
$catalog = Import-Csv -LiteralPath (Join-Path $PSScriptRoot "../../packaging/menu-labels.tsv") -Encoding utf8 -Delimiter "`t"

function Get-VerbKeys {
    $keys = @("$Classes\*\shell\DandiCompress", "$Classes\Directory\shell\DandiCompress")
    foreach ($ext in $Extensions) {
        $keys += "$Classes\SystemFileAssociations\$ext\shell\DandiExtract"
        $keys += "$Classes\SystemFileAssociations\$ext\shell\DandiOpen"
    }
    return $keys
}

function Get-RegistrySnapshot {
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($root in @("$Classes\*", "$Classes\Directory", "$Classes\SystemFileAssociations")) {
        if (Test-Path -LiteralPath $root) {
            $lines.Add($root)
            Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue |
                ForEach-Object { $lines.Add($_.Name) }
        }
    }
    # Leading comma: an empty snapshot must stay an empty array, not $null.
    return ,[string[]]@($lines | Sort-Object)
}

function Get-DefaultValue([string]$Key) {
    return (Get-Item -LiteralPath $Key).GetValue("")
}

function Assert-Registered([string]$Locale, [string]$ExpectedCliPath) {
    foreach ($key in Get-VerbKeys) {
        if (-not (Test-Path -LiteralPath "$key\command")) { throw "missing verb: $key\command" }
    }
    $label = Get-DefaultValue "$Classes\*\shell\DandiCompress"
    $expected = $catalog | Where-Object locale -eq $Locale
    if ($label -cne $expected.compress) { throw "Unexpected $Locale compress label: $label" }
    foreach ($action in "Extract", "Open") {
        $actual = Get-DefaultValue "$Classes\SystemFileAssociations\.zip\shell\Dandi$action"
        if ($actual -cne $expected.$action) { throw "Unexpected $Locale $action label: $actual" }
    }
    $command = Get-DefaultValue "$Classes\*\shell\DandiCompress\command"
    if (-not $command.Contains("`"$ExpectedCliPath`"")) { throw "compress command '$command' does not run '$ExpectedCliPath'" }
    if (-not $command.Contains(" pack --no-overwrite ")) { throw "unsafe compress command: $command" }
    $model = (Get-Item -LiteralPath "$Classes\SystemFileAssociations\.zip\shell\DandiExtract").GetValue("MultiSelectModel")
    if ($model -ne "Player") { throw "extract MultiSelectModel '$model' (expected Player)" }
    Write-Output "  registered: '$label' -> $command"
}

function Assert-NotRegistered([AllowEmptyCollection()][string[]]$Baseline, [string]$When) {
    $left = @(Get-VerbKeys | Where-Object { Test-Path -LiteralPath $_ })
    if ($left.Count -gt 0) { throw "${When}: Dandi verbs left behind:`n$($left -join "`n")" }
    $now = Get-RegistrySnapshot
    $added = @($now | Where-Object { $_ -notin $Baseline })
    $removed = @($Baseline | Where-Object { $_ -notin $now })
    if ($added.Count -gt 0 -or $removed.Count -gt 0) {
        throw "${When}: registry differs from the pre-install snapshot:`nadded:`n$($added -join "`n")`nremoved:`n$($removed -join "`n")"
    }
    Write-Output "  no Dandi keys and no leftover parent keys ($When)"
}

function Invoke-Checked([string]$File, [string[]]$Arguments) {
    $proc = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw "$File $($Arguments -join ' ') exited with $($proc.ExitCode)" }
}

function Set-State([string]$Value) {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    [System.IO.File]::WriteAllText($StateFile, $Value)
}

$baseline = Get-RegistrySnapshot
Remove-Item -LiteralPath $StateFile -ErrorAction SilentlyContinue

# --- NSIS (per-user, %LOCALAPPDATA%\Dandi) ---
$nsisDir = Join-Path $env:LOCALAPPDATA "Dandi"
$nsisUninstaller = Join-Path $nsisDir "uninstall.exe"
$nsisCli = Join-Path $nsisDir "dandi.exe"

function Uninstall-Nsis {
    # `_?=` keeps the uninstaller in place so -Wait covers the whole run (hooks included).
    Invoke-Checked $nsisUninstaller @("/S", "_?=$nsisDir")
}

Write-Output "NSIS: fresh install registers the menu"
Invoke-Checked $NsisInstaller @("/S")
Assert-Registered "en" $nsisCli
Uninstall-Nsis
Assert-NotRegistered $baseline "after NSIS uninstall"

Write-Output "NSIS: reinstall keeps the menu off when the app turned it off"
Set-State "off"
Invoke-Checked $NsisInstaller @("/S")
Assert-NotRegistered $baseline "after NSIS install with state=off"
Uninstall-Nsis

Write-Output "NSIS: reinstall uses the language the app recorded"
Set-State "on zh-Hant"
Invoke-Checked $NsisInstaller @("/S")
Assert-Registered "zh-Hant" $nsisCli
Uninstall-Nsis
Assert-NotRegistered $baseline "after second NSIS uninstall"
Remove-Item -LiteralPath $StateFile -ErrorAction SilentlyContinue

# --- MSI (per-machine, Program Files\Dandi; actions impersonate this user) ---
$msiLog = Join-Path $env:RUNNER_TEMP "dandi-msi-install.log"
$msiUninstallLog = Join-Path $env:RUNNER_TEMP "dandi-msi-uninstall.log"
$msiCli = Join-Path $env:ProgramFiles "Dandi\dandi.exe"

function Write-MsiDiagnostics {
    Write-Output "--- diagnostics ---"
    Get-Process -Name "dandi*" -ErrorAction SilentlyContinue | Format-Table Id, Name, Path -AutoSize | Out-String | Write-Output
    foreach ($dir in @((Join-Path $env:ProgramFiles "Dandi"), $nsisDir)) {
        Write-Output "files under ${dir}:"
        Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { Write-Output "  $($_.FullName)" }
    }
    foreach ($log in @($msiLog, $msiUninstallLog)) {
        if (Test-Path -LiteralPath $log) {
            Write-Output "$log (Dandi / custom action lines):"
            Get-Content -LiteralPath $log | Select-String -Pattern "Dandi|Return value 3|INSTALLDIR|WIX_UPGRADE_DETECTED" | Select-Object -First 60 | ForEach-Object { Write-Output "  $_" }
        }
    }
}

# Tauri's installers remember the install folder in this key (NSIS keeps it after an
# uninstall), and the MSI would reuse the NSIS folder. Drop it to test a first MSI install.
Remove-Item -LiteralPath "HKCU:\Software\itp-adieum\Dandi" -Recurse -ErrorAction SilentlyContinue

try {
    Write-Output "MSI: install registers the menu"
    Assert-NotRegistered $baseline "before MSI install"
    Invoke-Checked "msiexec.exe" @("/i", "`"$MsiInstaller`"", "/qn", "/norestart", "/l*v", "`"$msiLog`"")
    Assert-Registered "en" $msiCli
    Invoke-Checked "msiexec.exe" @("/x", "`"$MsiInstaller`"", "/qn", "/norestart", "/l*v", "`"$msiUninstallLog`"")
    Assert-NotRegistered $baseline "after MSI uninstall"
}
catch {
    Write-MsiDiagnostics
    throw
}

Write-Output "Explorer right-click menu install/uninstall checks passed."
