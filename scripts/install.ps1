<#
Install the Meshlet agent on Windows from the rolling nightly release.
Existing configuration, keys and tokens survive upgrades (idempotent).

Usage:
  .\install.ps1 -ServerUrl https://meshlet.example.com -HubEndpoint 203.0.113.10:51820 `
                -BootstrapToken TOKEN -DeviceName home-windows
  .\install.ps1                 # upgrade: refresh binaries, keep the existing config

Offline/staged installs: set both $env:MESHLET_INSTALL_ARCHIVE (the Windows
zip) and $env:MESHLET_INSTALL_SHA256SUMS (the SHA256SUMS file) before running.

Install layout (per-user under %LOCALAPPDATA%\meshlet, so no elevation is
needed; the agent runs in the user session, not as a machine service):
  meshlet-agent.exe, meshlet-cli.exe,  binaries, replaced on every run; the
  meshlet.exe                           second CLI name keeps `meshlet info`
                                       working from PATH
  meshlet-tray.exe                     tray app (settings panel), replaced on
                                       every run; msvc links the WebView2
                                       loader statically, so no dll ships
  WebView2Loader.dll                   only present in windows-gnu packages,
                                       where the tray links the loader
                                       dynamically; shipped beside the exe
                                       because the tray cannot start without it
  wireguard.dll,                       wireguard-nt runtime (WG-NT-SWITCH),
  wireguard-nt-LICENSE.txt             replaced on every run; the official
                                       WireGuard for Windows install does not
                                       ship it (its tunnel service
                                       static-links it into wireguard.exe).
                                       Dormant until tunnel_backend=nt
  agent.toml                           created once, then preserved
  agent.key                            generated once, then preserved
  state\                               agent state directory

Autostart: two models are supported, and this script does not mix them.
  - Default: HKCU Run entries start both the agent (hidden) and the tray app at
    logon.
  - Service: if a `MeshletAgent` service exists, the SCM owns the agent and this
    script removes the HKCU Run agent entry instead of re-creating it, so an
    upgrade cannot resurrect a second launcher. Install it with
    `install-agent-service.ps1`, and converge a host that already has both with
    `migrate-to-service.ps1`.
The tray app is always started via HKCU Run (it needs an interactive session)
and locates its configuration itself (no arguments); its autostart entry uses
the same 'meshlet' value the app's settings page manages.
Legacy cleanup: the retired meshlet-tray-host.exe process/Run entry/autostart
task is stopped and removed on upgrade. Started from an SSH session the tray
lands in session 0 (icon invisible) — run from a logon session, or use a
console-session scheduled task, for real-machine walks.
Data-plane apply is rejected until real-machine acceptance passes — the agent
registers with the hub, heartbeats and reports status only.
Legacy convergence: the retired MSI leg installed into `C:\Program Files\Meshlet`
and registered `MeshletTray` / `MeshletUpgrade` scheduled tasks that could keep
launching a stale tray or reinstall the MSI over this install. Those hooks are
disabled/retargeted here so `%LOCALAPPDATA%\meshlet` is the single install root.
Configuration/keys: a fresh install writes `agent.toml` and lets the agent
generate `agent.key` on first boot (bootstrap.rs); upgrades preserve both.
#>
param(
    [string]$Version = 'nightly',
    [string]$Repo = 'cuihairu/meshlet',
    [string]$ServerUrl = 'https://meshlet.cuihairu.site',
    [string]$HubEndpoint = '',
    [string]$BootstrapToken = '',
    [string]$DeviceName = '',
    [string]$Interface = 'wg-meshlet',
    [switch]$NoStart,
    [switch]$NoStartTray
)

$ErrorActionPreference = 'Stop'

$asset = 'meshlet-nightly-windows-x86_64.zip'
# The install tag decides the update channel: dev follows daily builds, stable
# only ever sees stable releases. Recorded in agent.toml on a fresh install.
if ($Version -eq 'nightly' -or $Version -like '*dev*') {
    $channel = 'dev'
} else {
    $channel = 'stable'
}
$installDir = Join-Path $env:LOCALAPPDATA 'meshlet'
$configPath = Join-Path $installDir 'agent.toml'
$keyPath = Join-Path $installDir 'agent.key'
$stateDir = Join-Path $installDir 'state'
$agentExe = Join-Path $installDir 'meshlet-agent.exe'
$trayExe = Join-Path $installDir 'meshlet-tray.exe'

function Fail([string]$Message) {
    throw "meshlet installer: $Message"
}

function ConvertTo-TomlString([string]$Value) {
    if ($Value -match '[\r\n]') { Fail 'configuration values must be a single line' }
    $escaped = $Value -replace '\\', '\\'
    $escaped = $escaped -replace '"', '\"'
    return '"' + $escaped + '"'
}

function Select-Checksum([string]$ChecksumFile, [string]$Name) {
    # Select exactly one checksum line for the asset; never let a crafted
    # SHA256SUMS pick an arbitrary filename.
    $found = @(Get-Content $ChecksumFile | Where-Object {
        $_ -match ('^[0-9a-f]{64}\s+\*?' + [regex]::Escape($Name) + '$') })
    if ($found.Count -ne 1) { Fail "missing or duplicate checksum for $Name" }
    return ($found[0] -split '\s+')[0]
}

function Verify-FileHash([string]$Path, [string]$Expected) {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) { Fail "checksum failed for $Path" }
}

function Stop-AgentLaunchers([string]$ExecutablePath) {
    try {
        Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
            Where-Object {
                $_.CommandLine -and
                $_.CommandLine.IndexOf($ExecutablePath, [StringComparison]::OrdinalIgnoreCase) -ge 0
            } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    catch {
        Write-Warning "could not enumerate agent launcher processes: $($_.Exception.Message)"
    }
}

function Stop-InstalledProcess([string]$Name) {
    $deadline = (Get-Date).AddSeconds(10)
    do {
        $processes = @(Get-Process -Name $Name -ErrorAction SilentlyContinue)
        if (-not $processes) { return }
        $processes | Stop-Process -Force
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    Fail "could not stop the running $Name process"
}

function Disable-LegacyScheduledTask([string]$Name) {
    $existing = schtasks /Query /TN $Name /FO LIST 2>$null
    $queryCode = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    if ($queryCode -ne 0 -or -not $existing) { return $false }
    schtasks /Change /TN $Name /DISABLE 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "could not disable legacy scheduled task '$Name' (exit $LASTEXITCODE); disable it manually in Task Scheduler"
    }
    $global:LASTEXITCODE = 0
    return $true
}

function Converge-LegacyInstall {
    # The retired MSI leg installed into C:\Program Files\Meshlet and left
    # scheduled tasks behind. Keep one install root: %LOCALAPPDATA%\meshlet.
    $legacyExes = @(
        'C:\Program Files\Meshlet\meshlet-tray.exe',
        'C:\Program Files\Meshlet\meshlet-tray-host.exe'
    )
    $taskInfo = (schtasks /Query /TN MeshletTray /FO LIST /V 2>$null) -join "`n"
    $queryCode = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    if ($queryCode -eq 0 -and $taskInfo) {
        if ($legacyExes | Where-Object { $taskInfo -match [regex]::Escape($_) }) {
            Write-Host 'Retargeting legacy MeshletTray scheduled task to the per-user install...'
            schtasks /Change /TN MeshletTray /TR "`"$trayExe`"" 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning 'could not retarget MeshletTray; disabling it instead'
                Disable-LegacyScheduledTask 'MeshletTray' | Out-Null
            }
            $global:LASTEXITCODE = 0
        }
    }
    # MeshletUpgrade re-ran msiexec against meshlet-nightly.msi; meshlet-tray
    # launched the retired tray host. Neither belongs to the official layout.
    foreach ($legacy in 'MeshletUpgrade', 'meshlet-tray', 'MeshletTrayHost') {
        if (Disable-LegacyScheduledTask $legacy) {
            Write-Host "Disabled legacy scheduled task: $legacy"
        }
    }
}

# --- Validate new-install parameters before touching anything ---
$configExists = Test-Path $configPath
if (-not $configExists) {
    # A default now exists; an empty value can only come from an explicit "",
    # which is a mistake worth naming rather than silently replacing.
    if (-not $ServerUrl) { Fail '-ServerUrl was passed empty; omit it to use the default hub' }
    if ($ServerUrl -notmatch '^https?://') { Fail '-ServerUrl must use http:// or https://' }
    if (-not $HubEndpoint) { Fail 'a new agent install requires -HubEndpoint' }
    if (-not $BootstrapToken) { Fail 'a new agent install requires -BootstrapToken' }
    if (-not $DeviceName) { Fail 'a new agent install requires -DeviceName' }
}

New-Item -ItemType Directory -Force -Path $installDir, $stateDir | Out-Null

# --- Obtain the archive (download or staged) and verify its SHA-256 ---
$work = Join-Path ([IO.Path]::GetTempPath()) ('meshlet-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $archivePath = Join-Path $work $asset
    $archive = $env:MESHLET_INSTALL_ARCHIVE
    $checksums = $env:MESHLET_INSTALL_SHA256SUMS
    if ($archive -or $checksums) {
        if (-not ($archive -and $checksums)) {
            Fail 'staged installs require both archive and checksum environment variables'
        }
        if (-not ((Test-Path $archive) -and (Test-Path $checksums))) {
            Fail 'staged archive or checksum file is missing'
        }
        Write-Host "Verifying staged Meshlet $Version..."
        Verify-FileHash $archive (Select-Checksum $checksums $asset)
        Copy-Item $archive $archivePath
    }
    else {
        Write-Host "Downloading Meshlet $Version..."
        $base = "https://github.com/$Repo/releases/download/$Version"
        $sumsPath = Join-Path $work 'SHA256SUMS'
        Invoke-RestMethod -Uri "$base/SHA256SUMS" -OutFile $sumsPath
        Invoke-RestMethod -Uri "$base/$asset" -OutFile $archivePath
        Verify-FileHash $archivePath (Select-Checksum $sumsPath $asset)
    }

    Expand-Archive -Path $archivePath -DestinationPath (Join-Path $work 'package') -Force
    foreach ($name in 'meshlet-agent.exe', 'meshlet-cli.exe', 'meshlet-tray.exe', 'wireguard.dll') {
        if (-not (Test-Path (Join-Path $work "package\$name"))) {
            Fail "release archive is incomplete: $name missing"
        }
    }
    Stop-AgentLaunchers $agentExe
    Stop-InstalledProcess 'meshlet-agent'
    Stop-InstalledProcess 'meshlet-tray'
    # Legacy cleanup: stop the retired tray host and drop its autostart hooks.
    Stop-InstalledProcess 'meshlet-tray-host'
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
        -Name 'meshlet-tray-host' -ErrorAction SilentlyContinue
    schtasks /Change /TN MeshletTrayHost /DISABLE 2>$null | Out-Null
    $global:LASTEXITCODE = 0  # legacy tray-host task may not exist; absence is not an error
    Remove-Item (Join-Path $installDir 'meshlet-tray-host.exe') -Force -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $work 'package\meshlet-agent.exe') (Join-Path $installDir 'meshlet-agent.exe') -Force
    $cliSource = Join-Path $work 'package\meshlet-cli.exe'
    Copy-Item $cliSource (Join-Path $installDir 'meshlet-cli.exe') -Force
    # `meshlet` is the documented command name; Windows resolves .exe from PATH.
    # Keep the release artifact name too so self-update and existing scripts
    # continue to find meshlet-cli.exe.
    Copy-Item $cliSource (Join-Path $installDir 'meshlet.exe') -Force
    Copy-Item (Join-Path $work 'package\meshlet-tray.exe') (Join-Path $installDir 'meshlet-tray.exe') -Force
    # WebView2 loader: required only when the tray links it dynamically. msvc
    # embeds it (WebView2LoaderStatic); windows-gnu imports WebView2Loader.dll
    # and the tray aborts at load time with 0xC0000135 without it — before any
    # logging, so the only symptom is "the tray never appears".
    if (Test-Path (Join-Path $work 'package\WebView2Loader.dll')) {
        Copy-Item (Join-Path $work 'package\WebView2Loader.dll') (Join-Path $installDir 'WebView2Loader.dll') -Force
    }
    Copy-Item (Join-Path $work 'package\wireguard.dll') (Join-Path $installDir 'wireguard.dll') -Force
    Copy-Item (Join-Path $work 'package\wireguard-nt-LICENSE.txt') (Join-Path $installDir 'wireguard-nt-LICENSE.txt') -Force
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

# --- Configuration and key: generate once, then preserve across upgrades ---
if ($configExists) {
    Write-Host "Preserving existing configuration: $configPath"
}
else {
    # Pre-generate with WireGuard for Windows' wg.exe when available, matching
    # the Linux installer. Otherwise meshlet-agent generates agent.key itself
    # on first boot (apps/agent/src/bootstrap.rs::register), so this is not an
    # error and must not block installation.
    $wg = Get-Command 'wg.exe' -ErrorAction SilentlyContinue
    if (-not $wg) {
        $candidate = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
        if (Test-Path $candidate) { $wg = $candidate }
    }
    if ($wg -and -not (Test-Path $keyPath)) {
        & $wg genkey | Set-Content -Path $keyPath -Encoding ascii
    }
    elseif (-not (Test-Path $keyPath)) {
        Write-Host 'agent.key absent; meshlet-agent will generate it on first boot.'
    }
    $config = @(
        "server_url = $(ConvertTo-TomlString $ServerUrl)"
        "state_dir = $(ConvertTo-TomlString $stateDir)"
        "bootstrap_token = $(ConvertTo-TomlString $BootstrapToken)"
        "device_name = $(ConvertTo-TomlString $DeviceName)"
        ''
        '[dataplane]'
        'enabled = true'
        "interface = $(ConvertTo-TomlString $Interface)"
        "private_key_file = $(ConvertTo-TomlString $keyPath)"
        "hub_endpoint = $(ConvertTo-TomlString $HubEndpoint)"
        'poll_interval_secs = 30'
        ''
        '[upgrade]'
        'enabled = true'
        'check_interval_secs = 3600'
        "channel = '$channel'"
        if ($ServerUrl) {
            "index_url = $(ConvertTo-TomlString ($ServerUrl.TrimEnd('/') + '/api/v1/release-index'))"
        }
    ) -join [Environment]::NewLine
    Set-Content -Path $configPath -Value $config -Encoding ascii
}

# --- PATH (user scope, idempotent) ---
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$pathParts = @($userPath -split ';' | Where-Object { $_ })
if ($pathParts -notcontains $installDir) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$installDir", 'User')
    Write-Host "Added $installDir to the user PATH (new terminals pick it up)."
}

# --- Autostart (HKCU Run; agent hidden, tray app needs no arguments) ---
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$agentCmd = "powershell -NoProfile -WindowStyle Hidden -Command `"& '$agentExe' '$configPath'`""
$trayCmd = "`"$trayExe`""
# Set-ItemProperty cannot create a registry key; ensure it exists (a clean
# image may not have created HKCU Run yet) before writing autostart entries.
New-Item -Path $runKey -Force | Out-Null
# A host migrated to the service model (see migrate-to-service.ps1) must not get
# its HKCU Run agent entry back on the next upgrade: the SCM is the only launcher
# there, and a second one yields two agents competing for the single-instance
# lock and for the executable file during upgrades. The tray entry is always
# (re)written — the tray needs an interactive session and is never a service.
$serviceHostsAgent = $null -ne (Get-Service -Name 'MeshletAgent' -ErrorAction SilentlyContinue)
if ($serviceHostsAgent) {
    Remove-ItemProperty -Path $runKey -Name 'meshlet-agent' -ErrorAction SilentlyContinue
    Write-Host 'MeshletAgent service detected: the SCM owns the agent; HKCU Run agent entry removed.'
    Set-ItemProperty -Path $runKey -Name 'meshlet' -Value $trayCmd
}
elseif ($NoStart) {
    Remove-ItemProperty -Path $runKey -Name 'meshlet-agent' -ErrorAction SilentlyContinue
}
else {
    Set-ItemProperty -Path $runKey -Name 'meshlet-agent' -Value $agentCmd
    # Value name 'meshlet' matches the app's own settings-page autostart
    # toggle (set_autostart), so the installer and the app manage one entry.
    Set-ItemProperty -Path $runKey -Name 'meshlet' -Value $trayCmd
}

# --- Retire legacy MSI scheduled-task hooks ---
Converge-LegacyInstall

# --- Start now if it is not already running ---
if (-not $NoStart -and -not $serviceHostsAgent -and -not (Get-Process -Name 'meshlet-agent' -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath $agentExe `
        -ArgumentList $configPath `
        -WindowStyle Hidden
}

if (-not $NoStartTray -and -not (Get-Process -Name 'meshlet-tray' -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath $trayExe
}

if (-not (Test-Path -LiteralPath $configPath)) {
    Fail "installation finished without a configuration file: $configPath"
}
Write-Host "Installed Meshlet $Version (agent) into $installDir"
$keyState = if (Test-Path -LiteralPath $keyPath) { 'present' } else { 'generated by agent on first boot' }
Write-Host "Configuration: $configPath (agent.key: $keyState)"
if ($NoStart) { Write-Host 'Autostart disabled (-NoStart); the agent was not started.' }
else { Write-Host 'Agent and tray autostart registered for the current user.' }
if ($NoStartTray) { Write-Host 'The tray app was not started (-NoStartTray); logon autostart remains registered.' }
Write-Host 'Approve this device in the console, then apply the network revision.'
Write-Host 'Note: data-plane apply is rejected on Windows until real-machine acceptance passes (see README).'
