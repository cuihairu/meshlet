<#
Install (or remove) the standalone Meshlet relay-agent as a Windows service (ADR-018).

Requires elevation (sc.exe create/delete of a LocalSystem service).

Usage (elevated PowerShell):
  .\install-relay-agent-service.ps1
  .\install-relay-agent-service.ps1 -RelayExe 'C:\...\meshlet-relay-agent.exe' -ConfigPath 'C:\...\relay-agent.toml'
  .\install-relay-agent-service.ps1 -Uninstall

Security notes:
  - relay-agent.toml contains an mlr_ Bearer credential; private_key_file and
    [transport] TLS key files must be ACL'd to SYSTEM + Administrators only.
  - Do not also launch meshlet-relay-agent via HKCU Run / Task Scheduler for the
    same state_dir: the SCM service must be the unique launcher (the instance
    lock will otherwise refuse the second process).
#>
param(
    [string]$ServiceName = 'MeshletRelayAgent',
    [string]$DisplayName = 'Meshlet Relay Agent',
    [string]$RelayExe = (Join-Path $env:ProgramFiles 'Meshlet\meshlet-relay-agent.exe'),
    [string]$ConfigPath = (Join-Path $env:ProgramData 'meshlet-relay\relay-agent.toml'),
    [switch]$Uninstall,
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw "meshlet relay service install: $Message"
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
        $deadline = (Get-Date).AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 500
            $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        } while ($null -ne $current -and $current.Status -ne 'Stopped' -and (Get-Date) -lt $deadline)
        if ($null -ne $current -and $current.Status -ne 'Stopped') {
            Write-Warning "Service '$ServiceName' had not stopped after 15s; continuing with delete"
        }
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "sc delete $ServiceName failed (exit $LASTEXITCODE)" }
    Write-Host "Service '$ServiceName' removed (config/state files under ProgramData are preserved)."
    exit 0
}

if (-not (Test-Path -LiteralPath $RelayExe)) { Fail "relay executable not found: $RelayExe" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { Fail "relay config not found: $ConfigPath" }

# `--service` is the opt-in marker; the config path is parsed from the process
# command line by service_mode::config_path_from_command_line in Rust.
$quotedExe = '"' + $RelayExe + '"'
$quotedCfg = '"' + $ConfigPath + '"'
$binPath = $quotedExe + ' --service ' + $quotedCfg
Write-Host "Service binPath: $binPath"

$state = Get-ServiceState $ServiceName
if ($state -ne 'Absent') {
    Write-Host "Service '$ServiceName' exists (state: $state); stopping before reconfiguring..."
    if ($state -ne 'Stopped') {
        & sc.exe stop $ServiceName | Out-Null
        $deadline = (Get-Date).AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 500
            $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        } while ($null -ne $current -and $current.Status -ne 'Stopped' -and (Get-Date) -lt $deadline)
        if ($null -ne $current -and $current.Status -ne 'Stopped') {
            Write-Warning "Service '$ServiceName' had not stopped after 15s; instance lock may still be held"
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
Write-Host 'Ensure relay-agent.toml, private_key_file and TLS key files are ACL-restricted to SYSTEM + Administrators.'
Write-Host 'Ensure no HKCU Run / Task Scheduler entry launches meshlet-relay-agent against the same state_dir.'

if (-not $NoStart) {
    & sc.exe start $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "sc start $ServiceName failed (exit $LASTEXITCODE)" }
    Write-Host "Service '$ServiceName' started. Check with: sc query $ServiceName"
} else {
    Write-Host 'Service created but not started (-NoStart).'
}
