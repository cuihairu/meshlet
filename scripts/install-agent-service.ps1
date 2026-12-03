<#
Install (or remove) the Meshlet agent as a genuine Windows service.

This is OPT-IN. The default install.ps1 keeps the user-session HKCU Run
launcher; this script is for hosts that want the agent to run under the SCM
(start=auto, restart-on-failure) regardless of interactive logon.

Why a service instead of the S4U boot task (install-agent-boot-task.ps1)?
  - SCM owns the lifecycle: start=auto, failure recovery, sc start/stop/status.
  - The agent opts in with `--service`; StartServiceCtrlDispatcherW must be the
    first thing the process does, so SCM (not a script) launches the binary.
  - Agent STOP is graceful: the reconcile loop releases the single-instance
    lock and the local IPC socket before reporting SERVICE_STOPPED.

ADR-008 boundary: hosting changes only. The agent uses the same startup
sequence, reconcile loop and (unsupported/tunnel-only) dataplane backend as the
default launch path. This script does NOT enable or alter data-plane semantics.

Tray is intentionally NOT a service (its icon needs an interactive session).
Keep the tray's HKCU Run entry from install.ps1; it reaches this service over
the local IPC socket in %LOCALAPPDATA%\meshlet\state\local-agent.sock.

Requires elevation (sc.exe create/delete of a LocalSystem service).

Usage (elevated PowerShell):
  .\install-agent-service.ps1
  .\install-agent-service.ps1 -AgentExe 'C:\...\meshlet-agent.exe' -ConfigPath 'C:\...\agent.toml'
  .\install-agent-service.ps1 -Uninstall
#>
param(
    [string]$ServiceName = 'MeshletAgent',
    [string]$DisplayName = 'Meshlet Agent',
    [string]$AgentExe = (Join-Path $env:LOCALAPPDATA 'meshlet\meshlet-agent.exe'),
    [string]$ConfigPath = (Join-Path $env:LOCALAPPDATA 'meshlet\agent.toml'),
    [switch]$Uninstall,
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw "meshlet service install: $Message"
}

function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Fail 'installing/removing a Windows service requires an elevated session'
    }
}

function Get-ServiceState([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return 'Absent' }
    return $svc.Status.ToString()
}

Assert-Admin

if ($Uninstall) {
    $state = Get-ServiceState $ServiceName
    if ($state -eq 'Absent') {
        Write-Host "Service '$ServiceName' is not installed; nothing to do."
        exit 0
    }
    Write-Host "Stopping and removing service '$ServiceName' (current state: $state)..."
    if ($state -ne 'Stopped') {
        & sc.exe stop $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "sc stop returned $LASTEXITCODE; continuing with delete" }
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "sc delete $ServiceName failed (exit $LASTEXITCODE)" }
    Write-Host "Service '$ServiceName' removed."
    Write-Host 'Note: any HKCU Run launcher from install.ps1 is untouched. Re-run install.ps1 -NoStart to remove it.'
    exit 0
}

# --- install / upgrade path ---
if (-not (Test-Path -LiteralPath $AgentExe)) { Fail "agent executable not found: $AgentExe" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { Fail "agent config not found: $ConfigPath" }

# binPath must quote the exe and each argument separately. `--service` is the
# opt-in marker; the config path is read by config_path_from_args in Rust.
$quotedExe = '"' + $AgentExe + '"'
$quotedCfg = '"' + $ConfigPath + '"'
$binPath = $quotedExe + ' --service ' + $quotedCfg
Write-Host "Service binPath: $binPath"

$state = Get-ServiceState $ServiceName
if ($state -ne 'Absent') {
    Write-Host "Service '$ServiceName' exists (state: $state); stopping before reconfiguring..."
    if ($state -ne 'Stopped') {
        & sc.exe stop $ServiceName | Out-Null
        # sc stop is asynchronous. Wait for the agent to actually release the
        # single-instance lock and IPC socket instead of assuming 3 seconds.
        $deadline = (Get-Date).AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 500
            $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        } while ($null -ne $current -and $current.Status -ne 'Stopped' -and (Get-Date) -lt $deadline)
        if ($null -ne $current -and $current.Status -ne 'Stopped') {
            Write-Warning "Service '$ServiceName' had not stopped after 15s; lock/socket may still be held"
        }
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "sc delete $ServiceName failed (exit $LASTEXITCODE)" }
}

& sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= $DisplayName obj= LocalSystem | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "sc create $ServiceName failed (exit $LASTEXITCODE)" }

# Restart on failure: 3 attempts, 60s apart, reset counter after 1 day.
& sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "sc failure returned $LASTEXITCODE (service still created)" }

Write-Host "Created service '$ServiceName' (start=auto, LocalSystem, restart-on-failure)."
Write-Host 'Important: remove the HKCU Run agent entry so the SCM service is the only launcher:'
Write-Host "  Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'meshlet-agent' -ErrorAction SilentlyContinue"
Write-Host 'The tray HKCU Run entry (name: meshlet) must stay; it talks to this service over local IPC.'
Write-Host 'Hosting is now unique: SCM service = the only agent launcher. Do NOT also enable the HKCU Run agent entry or the S4U boot task (install-agent-boot-task.ps1).'
Write-Host 'Note: the IPC endpoint is created by LocalSystem. If the interactive tray cannot connect, grant the user access to the state dir / named pipe; no tray service is installed.'
Write-Host 'LocalSystem IPC ACL acceptance checklist: docs/zh/guide/windows-agent-hosting.md'

if (-not $NoStart) {
    & sc.exe start $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "sc start $ServiceName failed (exit $LASTEXITCODE)" }
    Write-Host "Service '$ServiceName' started. Check with: sc query $ServiceName"
}
else {
    Write-Host 'Service created but not started (-NoStart).'
}
