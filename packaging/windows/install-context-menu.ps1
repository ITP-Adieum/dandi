#Requires -Version 5.1
<#
.SYNOPSIS
    Installs per-user (HKCU) Windows Explorer context menu entries for Dandi.
.DESCRIPTION
    Registers clean HKCU Explorer shell verbs without requiring Administrator UAC
    and without duplicating Windows 10 / Windows 11 registrations (NanaZip#328):
      - Files & folders: "Compress with Dandi" -> dandi.exe pack
      - Archive extensions (.zip, .7z, .rar, .z01, .001, .tar, .tgz, .gz, .zst, .bz2, .xz, .tzst, .tbz2, .txz):
          "Extract with Dandi" -> dandi.exe unpack --mode smart
          "Open with Dandi"    -> dandi-desktop.exe
    Labels are localized. Re-running the script overwrites labels and
    commands in place, so it is also how the desktop app switches menu language.
.PARAMETER DandiBin
    Optional explicit path to dandi.exe.
.PARAMETER DesktopBin
    Optional explicit path to dandi-desktop.exe.
.PARAMETER Language
    Menu label language: BCP-47 language tag. Defaults to the Windows UI language.
.PARAMETER RegistryRoot
    Optional HKCU registry prefix (default: HKCU:\Software\Classes).
.PARAMETER SkipIfDisabled
    Do nothing when the desktop app's settings have the right-click menu turned off.
    Used by the NSIS and MSI installers so a reinstall respects that choice.
.PARAMETER DryRun
    Print planned registry writes without modifying the registry.
#>
[CmdletBinding()]
param(
    [string]$DandiBin = "",
    [string]$DesktopBin = "",
    [string]$Language = "",
    [string]$RegistryRoot = "HKCU:\Software\Classes",
    [switch]$SkipIfDisabled,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ArchiveExtensions = @(
    ".zip", ".7z", ".rar", ".z01", ".001", ".tar", ".tgz", ".gz",
    ".zst", ".bz2", ".xz", ".tzst", ".tbz2", ".txz"
)

# Explicit UTF-8 also works in Windows PowerShell 5.1.
$MenuLabels = @{}
Import-Csv -LiteralPath (Join-Path $PSScriptRoot "..\menu-labels.tsv") -Delimiter "`t" -Encoding UTF8 | ForEach-Object {
    $MenuLabels[$_.locale] = $_
}

function Resolve-MenuLanguage {
    param([string]$Requested)
    if (-not $Requested) { $Requested = (Get-UICulture).Name }
    # NSIS supplies the language identifier selected by the installer.
    if ($Requested -match '^\d+$') {
        $Requested = [Globalization.CultureInfo]::GetCultureInfo([int]$Requested).Name
    }
    if ($MenuLabels.ContainsKey($Requested)) { return $Requested }
    $parts = $Requested -split '[-_]'
    switch ($parts[0]) {
        'zh' {
            if ($parts -contains 'Hant') { return 'zh-Hant' }
            if ($parts -contains 'Hans') { return 'zh-Hans' }
            if ($parts -match '^(TW|HK|MO)$') { return 'zh-Hant' }
            return 'zh-Hans'
        }
        'pt' { return 'pt-BR' }
    }
    if ($MenuLabels.ContainsKey($parts[0])) { return $parts[0] }
    return "en"
}

function Resolve-SubKeyRoot {
    param([string]$Root)
    $normalized = $Root.Trim()
    if ($normalized -match '^HKCU:\\(.+)$') {
        return $Matches[1].Trim('\')
    }
    if ($normalized -match '^HKEY_CURRENT_USER\\(.+)$') {
        return $Matches[1].Trim('\')
    }
    if ($normalized -match '^[A-Za-z0-9_]+:') {
        throw "RegistryRoot must point to HKCU (got '$Root')."
    }
    return $normalized.Trim('\')
}

function Resolve-BinaryPath {
    param(
        [string]$ExplicitPath,
        [string[]]$PreferredPaths,
        [string[]]$CommandNames,
        [string[]]$CandidatePaths,
        [string]$FallbackName
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        return $ExplicitPath
    }
    foreach ($preferred in $PreferredPaths) {
        if (-not [string]::IsNullOrWhiteSpace($preferred) -and (Test-Path -LiteralPath $preferred -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $preferred).Path
        }
    }
    foreach ($cmdName in $CommandNames) {
        $cmd = Get-Command -Name $cmdName -ErrorAction SilentlyContinue
        if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
            return $cmd.Source
        }
    }
    foreach ($candidate in $CandidatePaths) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return $candidate
        }
    }
    return $FallbackName
}

function Set-ShellVerb {
    param(
        [string]$VerbSubKey,
        [string]$Label,
        [string]$CommandLine,
        [string]$IconValue,
        [string]$MultiSelectModel = "",
        [switch]$DryRunMode
    )
    if ($DryRunMode) {
        Write-Output "[dry-run] HKCU:\$VerbSubKey"
        Write-Output "          (Default) = $Label"
        Write-Output "          command   = $CommandLine"
        return
    }

    $verbKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($VerbSubKey)
    if ($null -eq $verbKey) {
        throw "Failed to create registry key: HKCU:\$VerbSubKey"
    }
    try {
        $verbKey.SetValue("", $Label, [Microsoft.Win32.RegistryValueKind]::String)
        if (-not [string]::IsNullOrWhiteSpace($IconValue)) {
            $verbKey.SetValue("Icon", $IconValue, [Microsoft.Win32.RegistryValueKind]::String)
        }
        if (-not [string]::IsNullOrWhiteSpace($MultiSelectModel)) {
            $verbKey.SetValue("MultiSelectModel", $MultiSelectModel, [Microsoft.Win32.RegistryValueKind]::String)
        }
        $cmdKey = $verbKey.CreateSubKey("command")
        if ($null -eq $cmdKey) {
            throw "Failed to create command subkey under: HKCU:\$VerbSubKey"
        }
        try {
            $cmdKey.SetValue("", $CommandLine, [Microsoft.Win32.RegistryValueKind]::String)
        }
        finally {
            $cmdKey.Dispose()
        }
    }
    finally {
        $verbKey.Dispose()
    }
}

if ($SkipIfDisabled) {
    # "off" or "on <lang>", written by the desktop app (src-tauri/src/shell_integration.rs)
    # under its Tauri app config dir, %APPDATA%\<bundle identifier>. The recorded language
    # wins over the installer's so an update keeps the labels the app last chose.
    $stateFile = Join-Path ([Environment]::GetFolderPath("ApplicationData")) "com.itp-adieum.dandi\context-menu.state"
    $state = ""
    if (Test-Path -LiteralPath $stateFile -PathType Leaf) {
        $state = [string](Get-Content -LiteralPath $stateFile -Raw -ErrorAction SilentlyContinue)
    }
    if ($state -match '^\s*off') {
        Write-Output "Right-click menu is turned off in Dandi settings; leaving it unregistered."
        return
    }
    if ($state -match '^\s*on\s+(\S+)\s*$' -and $MenuLabels.ContainsKey($Matches[1])) {
        $Language = $Matches[1]
    }
}

$subRoot = Resolve-SubKeyRoot -Root $RegistryRoot
if ([string]::IsNullOrWhiteSpace($subRoot)) {
    throw "RegistryRoot cannot be empty."
}

$localAppData = [Environment]::GetFolderPath("LocalApplicationData")
$programFiles = [Environment]::GetFolderPath("ProgramFiles")
$userProfile  = [Environment]::GetFolderPath("UserProfile")

$bundleRoot = ""
if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $packagingDir = Split-Path -Parent $PSScriptRoot
    if (-not [string]::IsNullOrWhiteSpace($packagingDir)) {
        $bundleRoot = Split-Path -Parent $packagingDir
    }
}

$preferredDandiPaths = if (-not [string]::IsNullOrWhiteSpace($bundleRoot)) {
    @((Join-Path $bundleRoot "dandi.exe"))
} else {
    @()
}
$preferredDesktopPaths = if (-not [string]::IsNullOrWhiteSpace($bundleRoot)) {
    @((Join-Path $bundleRoot "dandi-desktop.exe"))
} else {
    @()
}

$resolvedDandi = Resolve-BinaryPath `
    -ExplicitPath $DandiBin `
    -PreferredPaths $preferredDandiPaths `
    -CommandNames @("dandi.exe", "dandi") `
    -CandidatePaths @(
        (Join-Path $localAppData "Dandi\dandi.exe"),
        (Join-Path $localAppData "Programs\Dandi\dandi.exe"),
        (Join-Path $programFiles "Dandi\dandi.exe"),
        (Join-Path $userProfile ".cargo\bin\dandi.exe")
    ) `
    -FallbackName "dandi.exe"

$resolvedDesktop = Resolve-BinaryPath `
    -ExplicitPath $DesktopBin `
    -PreferredPaths $preferredDesktopPaths `
    -CommandNames @("dandi-desktop.exe") `
    -CandidatePaths @(
        (Join-Path $localAppData "Dandi\dandi-desktop.exe"),
        (Join-Path $localAppData "Programs\Dandi\dandi-desktop.exe"),
        (Join-Path $programFiles "Dandi\dandi-desktop.exe")
    ) `
    -FallbackName "dandi-desktop.exe"

$cliIcon = if (Test-Path -LiteralPath $resolvedDesktop -PathType Leaf) {
    "`"$resolvedDesktop`",0"
} elseif (Test-Path -LiteralPath $resolvedDandi -PathType Leaf) {
    "`"$resolvedDandi`",0"
} else {
    ""
}
$desktopIcon = if (Test-Path -LiteralPath $resolvedDesktop -PathType Leaf) {
    "`"$resolvedDesktop`",0"
} else {
    $cliIcon
}

$menuLanguage = Resolve-MenuLanguage -Requested $Language
$labels = @{}
foreach ($action in "compress", "extract", "open") {
    $value = $MenuLabels[$menuLanguage].$action
    $labels[$action] = if ($value) { $value } else { $MenuLabels["en"].$action }
}

$compressCommand = "`"$resolvedDandi`" pack --no-overwrite -o `"%1.zip`" `"%1`""
$extractCommand  = "`"$resolvedDandi`" unpack --mode smart `"%1`""
$openCommand     = "`"$resolvedDesktop`" `"%1`""

# 1. All files (*) and folders (Directory) -> Compress
Set-ShellVerb `
    -VerbSubKey "$subRoot\*\shell\DandiCompress" `
    -Label $labels.Compress `
    -CommandLine $compressCommand `
    -IconValue $cliIcon `
    -DryRunMode:$DryRun

Set-ShellVerb `
    -VerbSubKey "$subRoot\Directory\shell\DandiCompress" `
    -Label $labels.Compress `
    -CommandLine $compressCommand `
    -IconValue $cliIcon `
    -DryRunMode:$DryRun

# 2. Archive extensions via SystemFileAssociations (non-destructive, zero ProgID hijacking).
# Without MultiSelectModel, Explorer hides command-line verbs once more than 15 items are
# selected; Player raises that to 100. Compress keeps the default because it makes one
# archive per selected item.
foreach ($ext in $ArchiveExtensions) {
    Set-ShellVerb `
        -VerbSubKey "$subRoot\SystemFileAssociations\$ext\shell\DandiExtract" `
        -Label $labels.Extract `
        -CommandLine $extractCommand `
        -IconValue $cliIcon `
        -MultiSelectModel "Player" `
        -DryRunMode:$DryRun

    Set-ShellVerb `
        -VerbSubKey "$subRoot\SystemFileAssociations\$ext\shell\DandiOpen" `
        -Label $labels.Open `
        -CommandLine $openCommand `
        -IconValue $desktopIcon `
        -MultiSelectModel "Player" `
        -DryRunMode:$DryRun
}

if (-not $DryRun) {
    Write-Output "Installed Dandi Explorer context menu entries under HKCU:\$subRoot"
    Write-Output "  dandi CLI:     $resolvedDandi"
    Write-Output "  dandi desktop: $resolvedDesktop"
    Write-Output "  language:      $menuLanguage"
    Write-Output "  extensions:    $($ArchiveExtensions -join ', ')"
}
