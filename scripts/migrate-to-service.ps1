<#
Migrate a Windows host to the single-launcher service model.

Why this exists
---------------
`install.ps1` establishes an HKCU Run entry for the agent, and older hosts also
carry a boot/logon scheduled task (`MeshletAgentDeploy`) and/or the plain
`meshlet-agent` task. Once `install-agent-service.ps1` is used, the SCM owns the
agent — but the old launchers are never removed. The result is several processes
competing for one single-instance lock:

  - Duplicate agents read the SAME config and state dir, so one of them wins the
    lock and the other exits, then whoever started last is the survivor. Which
    build is actually running becomes unpredictable.
  - A service-hosted agent runs as LocalSystem, whose home is
    `C:\Windows\system32\config\systemprofile`. Anything the agent resolves
    through `~` (the SSH config fragment, for example) lands there instead of in
    the interactive user's home, where nobody will find it.
  - Upgrading the binary fails with "file is in use" because a launcher that is
    not the service still holds the executable open.

This script removes every launcher except the service, and converges the service
to start=auto with restart-on-failure. It is idempotent: run it on any host, as
often as needed, in any state.

What it does NOT touch
----------------------
  - The tray. Its icon requires an interactive session, so it stays on the HKCU
    Run entry named `meshlet` (and/or the logon task). ZeroTier's UI works the
    same way: the engine is a service, the UI is a user process.
  - `wireguard.dll`, `agent.toml`, `agent.key`, `state\`. Configuration and state
    survive.

Service account
---------------
The service runs as LocalSystem by default. That is correct for the data plane
(installing routes and adapters needs SYSTEM), and it is what ZeroTierOneService
does too. The consequence is that `~` resolves to the system profile, so any
user-facing artifact must name its target explicitly — for the SSH fragment that
means `[ssh_config_sync] target_homes = ["C:/Users/<you>"]`.

Usage (elevated PowerShell):
  .\migrate-to-service.ps1
  .\migrate-to-service.ps1 -WhatIf          # report only, change nothing
  .\migrate-to-service.ps1 -ServiceName MeshletAgent -KeepTrayRunKey
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ServiceName = 'MeshletAgent',
    # Empty = derive from LOCALAPPDATA below. A default that calls Join-Path with
    # a null LOCALAPPDATA fails at parameter binding, before any message can
    # explain what is wrong.
    [string]$AgentExe = '',
    [string]$ConfigPath = '',
    # Scheduled tasks that launch the agent. Earlier installs used several names;
    # every one of them is a second launcher once the service exists.
    [string[]]$AgentTaskNames = @('meshlet-agent', 'MeshletAgentDeploy', 'MeshletAgent'),
    # HKCU Run value that starts the agent. The tray value ('meshlet') is kept.
    [string]$AgentRunValueName = 'meshlet-agent',
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw "meshlet migrate-to-service: $Message"
}

function Test-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# A dry run changes nothing, so it must work unelevated — that is exactly when an
# operator wants to see what the script would do. Only real changes require it.
if (-not $WhatIfPreference -and -not (Test-Admin)) {
    Fail 'this script changes services and machine-wide scheduled tasks and requires an elevated session (use -WhatIf to preview without elevation)'
}
if ($WhatIfPreference -and -not (Test-Admin)) {
    Write-Warning 'Not elevated: this is a preview only (-WhatIf). Re-run elevated to apply.'
}

# Resolve paths now that the environment is known. LOCALAPPDATA is absent in
# some elevated/service contexts, so fall back to the profile directory rather
# than failing on a null path.
$localAppData = $env:LOCALAPPDATA
if (-not $localAppData) {
    $localAppData = Join-Path $env:USERPROFILE 'AppData\Local'
    Write-Verbose "LOCALAPPDATA is not set; using $localAppData"
}
if (-not $AgentExe) { $AgentExe = Join-Path $localAppData 'meshlet\meshlet-agent.exe' }
if (-not $ConfigPath) { $ConfigPath = Join-Path $localAppData 'meshlet\agent.toml' }

if (-not (Test-Path -LiteralPath $AgentExe)) { Fail "agent executable not found: $AgentExe" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { Fail "agent config not found: $ConfigPath" }

Write-Host "=== meshlet: converge to the service launcher ==="
Write-Host "service:    $ServiceName"
Write-Host "agent exe:  $AgentExe"
Write-Host "config:     $ConfigPath"
Write-Host ''

# --- 1. Remove the redundant scheduled tasks -------------------------------
Write-Host '--- scheduled tasks ---'
foreach ($taskName in $AgentTaskNames) {
    # The ScheduledTasks module declares ShouldProcess on its getters too, so a
    # -WhatIf run would print "get task" noise and return nothing — making every
    # task look absent in the very report meant to show what would be removed.
    # $WhatIfPreference is scoped to this script, so suppress it around the read.
    $savedWhatIf = $WhatIfPreference
    $WhatIfPreference = $false
    try {
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    }
    finally {
        $WhatIfPreference = $savedWhatIf
    }
    if (-not $task) {
        Write-Host "  [$taskName] absent"
        continue
    }
    if ($PSCmdlet.ShouldProcess("scheduled task $taskName", 'unregister')) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host "  [$taskName] removed (was: $($task.State))"
    }
}

# --- 2. Remove the agent's HKCU Run entry, keep the tray's -----------------
# The Run key is per-user: an elevated shell still writes the invoking user's
# key, which is the one that logged in and launched the agent.
Write-Host '--- HKCU Run (per-user autostart) ---'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runProps = (Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue)
if ($runProps -and $runProps.PSObject.Properties.Name -contains $AgentRunValueName) {
    if ($PSCmdlet.ShouldProcess("HKCU Run value '$AgentRunValueName'", 'remove')) {
        Remove-ItemProperty -Path $runKey -Name $AgentRunValueName -ErrorAction Stop
        Write-Host "  [$AgentRunValueName] removed"
    }
}
else {
    Write-Host "  [$AgentRunValueName] absent"
}
if ($runProps -and $runProps.PSObject.Properties.Name -contains 'meshlet') {
    Write-Host "  [meshlet] kept (tray app; needs an interactive session)"
}
else {
    Write-Warning '  No tray autostart entry found. The tray will not start at logon; re-run install.ps1 or enable it in the app settings.'
}

# --- 3. Converge the service ----------------------------------------------
Write-Host '--- service ---'
$binPath = '"' + $AgentExe + '" --service "' + $ConfigPath + '"'
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

if (-not $svc) {
    if ($PSCmdlet.ShouldProcess("service $ServiceName", 'create')) {
        & sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= 'Meshlet Agent' obj= LocalSystem | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "sc create $ServiceName failed (exit $LASTEXITCODE)" }
        Write-Host "  [$ServiceName] created (start=auto, LocalSystem)"
    }
}
else {
    # Reconfigure even when present: an older install may point at a different
    # binPath, or have been created without --service (which would make the SCM
    # handshake fail at start).
    if ($PSCmdlet.ShouldProcess("service $ServiceName", 'reconfigure binPath')) {
        if ($svc.Status -ne 'Stopped') {
            & sc.exe stop $ServiceName | Out-Null
            # sc stop is asynchronous; wait for the agent to release the lock and
            # the IPC socket rather than assuming a fixed delay.
            $deadline = (Get-Date).AddSeconds(20)
            do {
                Start-Sleep -Milliseconds 500
                $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            } while ($null -ne $current -and $current.Status -ne 'Stopped' -and (Get-Date) -lt $deadline)
            if ($null -ne $current -and $current.Status -ne 'Stopped') {
                Fail "service $ServiceName did not stop within 20s; stop it manually and re-run"
            }
            Write-Host "  [$ServiceName] stopped"
        }
        & sc.exe config $ServiceName binPath= $binPath start= auto obj= LocalSystem | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "sc config $ServiceName failed (exit $LASTEXITCODE)" }
        Write-Host "  [$ServiceName] binPath converged"
    }
}

if ($PSCmdlet.ShouldProcess("service $ServiceName", 'set failure recovery')) {
    # Restart three times, 60s apart, resetting the counter after a day.
    & sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "sc failure returned $LASTEXITCODE (service still configured)" }
}

# --- 4. Kill any agent process the service does not own -------------------
# A leftover launcher-started agent holds the single-instance lock and the
# executable file, so it must go before the service starts and before the next
# binary upgrade.
Write-Host '--- stray processes ---'
# CIM cmdlets declare ShouldProcess, which floods a -WhatIf run with alias
# noise; the reads themselves change nothing, so suppress it around them.
$savedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
try {
    $service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
}
finally {
    $WhatIfPreference = $savedWhatIf
}
$servicePid = if ($service) { [int]$service.ProcessId } else { 0 }
$stray = @(Get-Process -Name 'meshlet-agent' -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $servicePid })
if ($stray.Count -eq 0) {
    Write-Host '  none'
}
else {
    foreach ($proc in $stray) {
        if ($PSCmdlet.ShouldProcess("process $($proc.Id)", 'stop')) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            Write-Host "  stopped pid $($proc.Id) (not owned by the service)"
        }
    }
}

# --- 5. Start ------------------------------------------------------------
if (-not $NoStart) {
    if ($PSCmdlet.ShouldProcess("service $ServiceName", 'start')) {
        & sc.exe start $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            # 1056 = already running; not a failure.
            if ($LASTEXITCODE -ne 1056) { Fail "sc start $ServiceName failed (exit $LASTEXITCODE)" }
        }
    }
}

# --- 6. Report -----------------------------------------------------------
Write-Host ''
Write-Host '--- result ---'
$savedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
try {
    $final = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
}
finally {
    $WhatIfPreference = $savedWhatIf
}
if ($final) {
    Write-Host ("  service {0}: {1} / {2} / pid {3}" -f $final.Name, $final.State, $final.StartMode, $final.ProcessId)
}
else {
    Fail "service $ServiceName is absent after migration"
}
$agents = @(Get-Process -Name 'meshlet-agent' -ErrorAction SilentlyContinue)
Write-Host ("  agent processes: {0}" -f $agents.Count)
foreach ($proc in $agents) { Write-Host "    pid $($proc.Id)" }
if ($agents.Count -ne 1) {
    Write-Warning "expected exactly one agent process; found $($agents.Count). Another launcher is still active."
}

$remainingTasks = @(foreach ($name in $AgentTaskNames) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { $name } })
if ($remainingTasks.Count -gt 0) {
    Write-Warning "agent scheduled tasks still present: $($remainingTasks -join ', ')"
}
$runAfter = (Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue)
if ($runAfter -and $runAfter.PSObject.Properties.Name -contains $AgentRunValueName) {
    Write-Warning "HKCU Run value '$AgentRunValueName' still present"
}

Write-Host ''
Write-Host 'Next: the service runs as LocalSystem, so `~` resolves to the system profile.'
Write-Host 'Any artifact meant for the interactive user must name that home explicitly. For the'
Write-Host 'SSH fragment, set in agent.toml:'
Write-Host ''
Write-Host '  [ssh_config_sync]'
Write-Host '  enabled = true'
# Single-quoted so the quotes are literal TOML; the double-quoted form would
# need escaping that PowerShell renders as a backslash, producing invalid TOML.
Write-Host ('  target_homes = ["C:/Users/' + $env:USERNAME + '"]')
Write-Host ''
Write-Host 'Keep install.ps1 -NoStart for future upgrades: it no longer re-registers the'
Write-Host 'HKCU Run agent entry when -NoStart is passed, so the service stays the only launcher.'
