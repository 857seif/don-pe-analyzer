<#
.SYNOPSIS
    Install Don (Dissect On) from its official GitHub releases.

.DESCRIPTION
    Resolves the latest release through the GitHub API at run time, picks the
    asset that matches this machine's OS and architecture, verifies the
    download, unpacks it, installs the binaries and confirms the version.

    Nothing is hard-coded to a release tag or URL.

.PARAMETER InstallDir
    Where to install. Default: %LOCALAPPDATA%\Programs\Don

.PARAMETER Version
    Install a specific release tag instead of the latest release.

.PARAMETER NoGui
    Install the command line only (skip don-gui.exe).

.PARAMETER DryRun
    Resolve the release and print what would be installed. Downloads nothing.

.PARAMETER Sha256
    Require this exact SHA-256 for the downloaded archive.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallDir C:\tools\don -NoGui
#>

[CmdletBinding()]
param(
    [string]$InstallDir = $(if ($env:DON_INSTALL_DIR) { $env:DON_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\Don' }),
    [string]$Version = $env:DON_VERSION,
    [switch]$NoGui,
    [switch]$DryRun,
    [string]$Sha256 = $env:DON_SHA256
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = '857seif/don-pe-analyzer'
$Api  = "https://api.github.com/repos/$Repo/releases"

# Windows PowerShell 5.1 defaults to TLS 1.0, which GitHub refuses.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11
} catch {
    # Older .NET without the enum member: fall back to the numeric value.
    try { [Net.ServicePointManager]::SecurityProtocol = 3072 } catch { }
}

function Write-Say  { param([string]$Text) Write-Host $Text }
function Write-Warn2 { param([string]$Text) Write-Host $Text -ForegroundColor Yellow }
function Fail {
    param([string]$Text)
    Write-Host "install.ps1: $Text" -ForegroundColor Red
    exit 1
}

# ------------------------------------------------------------------ environment

function Get-OsName {
    if ([System.Environment]::OSVersion.Platform -eq 'Win32NT') { return 'windows' }
    return 'unknown'
}

function Get-ArchName {
    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    }
    switch ($arch.ToUpper()) {
        'X64'     { return 'x86_64' }
        'AMD64'   { return 'x86_64' }
        'ARM64'   { return 'aarch64' }
        'X86'     { return 'i686' }
        default   { return 'unknown' }
    }
}

$OsName = Get-OsName
$ArchName = Get-ArchName

if ($OsName -ne 'windows') {
    Fail "this script installs the Windows build, and this is not Windows. On Linux or macOS use scripts/install.sh, or build from source: https://github.com/$Repo"
}

$AssetName = "don-$OsName-$ArchName.zip"

# ------------------------------------------------------------------ resolve

$headers = @{ 'Accept' = 'application/vnd.github+json'; 'User-Agent' = 'don-installer' }
if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $($env:GITHUB_TOKEN)" }

if ($Version) {
    $releaseUrl = "$Api/tags/$Version"
    Write-Say "resolving release tag $Version ..."
} else {
    $releaseUrl = "$Api/latest"
    Write-Say 'resolving the latest release ...'
}

try {
    $release = Invoke-RestMethod -Uri $releaseUrl -Headers $headers -UseBasicParsing
} catch {
    Fail "could not read $releaseUrl - the tag may not exist, or the network/proxy/GitHub rate limit stopped the request. Check https://github.com/$Repo/releases, retry with `$env:GITHUB_TOKEN set, or download the release by hand."
}

if (-not $release -or -not $release.tag_name) {
    Fail 'the release response had no tag name; GitHub may have rate-limited the request (set $env:GITHUB_TOKEN)'
}

$Tag = $release.tag_name
Write-Say "release: $Tag"
Write-Say "machine: $OsName/$ArchName  ->  looking for $AssetName"

$asset = $release.assets | Where-Object { $_.name -eq $AssetName } | Select-Object -First 1

if (-not $asset) {
    Write-Warn2 ''
    Write-Warn2 "No release asset matches this machine ($OsName/$ArchName)."
    Write-Warn2 'This release publishes:'
    foreach ($a in $release.assets) { Write-Warn2 ("  " + $a.name) }
    Write-Warn2 ''
    Write-Warn2 "There is no build for $OsName/$ArchName yet. Options:"
    Write-Warn2 "  1. Build from source (Rust 1.95+): https://github.com/$Repo"
    Write-Warn2 "     git clone https://github.com/$Repo; cd don-pe-analyzer; cargo build --release"
    Write-Warn2 '  2. Run the released build inside a matching VM or container.'
    exit 1
}

Write-Say "asset:   $($asset.name)"
Write-Say "url:     $($asset.browser_download_url)"
Write-Say "size:    $([math]::Round($asset.size / 1MB, 1)) MB"

if ($DryRun) {
    Write-Say 'dry run: nothing downloaded, nothing installed'
    exit 0
}

# ------------------------------------------------------------------ download

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("don-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null
$archive = Join-Path $work $AssetName

try {
    Write-Say 'downloading ...'
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $archive -UseBasicParsing -Headers @{ 'User-Agent' = 'don-installer' }

    $sum = (Get-FileHash -Path $archive -Algorithm SHA256).Hash.ToLower()
    Write-Say "sha256:  $sum"
    if ($Sha256 -and ($sum -ne $Sha256.ToLower())) {
        Fail "checksum mismatch: expected $Sha256, got $sum - refusing to install"
    }

    $unpacked = Join-Path $work 'unpacked'
    try {
        Expand-Archive -Path $archive -DestinationPath $unpacked -Force
    } catch {
        Fail "the downloaded archive could not be unpacked (corrupt download?): $($_.Exception.Message)"
    }

    $donSrc = Join-Path $unpacked 'don.exe'
    if (-not (Test-Path $donSrc)) {
        Fail 'the archive did not contain don.exe; the release layout changed, please report it'
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    $donDst = Join-Path $InstallDir 'don.exe'
    Copy-Item -Path $donSrc -Destination $donDst -Force

    if (-not $NoGui) {
        $guiSrc = Join-Path $unpacked 'don-gui.exe'
        if (Test-Path $guiSrc) { Copy-Item -Path $guiSrc -Destination (Join-Path $InstallDir 'don-gui.exe') -Force }
    }

    # Licence and notices travel with the binaries (GPL-2.0-or-later).
    foreach ($doc in @(@('LICENSE', 'LICENSE.don'), @('NOTICE', 'NOTICE.don'))) {
        $src = Join-Path $unpacked $doc[0]
        if (Test-Path $src) { Copy-Item -Path $src -Destination (Join-Path $InstallDir $doc[1]) -Force }
    }

    # User PATH, idempotent, no administrator rights.
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    $entries = $userPath -split ';' | Where-Object { $_ -ne '' }
    if (-not ($entries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        $newPath = if ($userPath.TrimEnd(';')) { $userPath.TrimEnd(';') + ';' + $InstallDir } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Say ''
        Write-Say "added $InstallDir to your user PATH (open a new terminal to pick it up)"
    }
    $env:Path = $env:Path + ';' + $InstallDir

    # Prove the binary starts on this machine.
    try {
        $versionOut = (& $donDst --version 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
    } catch {
        Write-Warn2 ''
        Write-Warn2 "Installed to $donDst, but the binary did not start: $($_.Exception.Message)"
        Write-Warn2 'This usually means a missing runtime or an endpoint agent quarantined the file.'
        Write-Warn2 'Check Windows Security protection history, then retry or build from source.'
        exit 1
    }

    Write-Say ''
    Write-Say "installed: $donDst"
    Write-Say "version:   $versionOut"
    if (-not $NoGui) {
        $guiDst = Join-Path $InstallDir 'don-gui.exe'
        if (Test-Path $guiDst) { Write-Say "gui:       $guiDst" }
    }
    Write-Say ''
    Write-Say 'try:  don <file> triage'
}
finally {
    if (Test-Path $work) { Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue }
}
