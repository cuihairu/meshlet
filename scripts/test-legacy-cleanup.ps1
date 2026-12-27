# Run without elevation. Load functions only, and isolate Windows integrations.
$ErrorActionPreference = 'Stop'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'install.ps1'), [ref]$null, [ref]$errors)
if ($errors) { throw ($errors -join "`n") }
foreach ($node in $ast.EndBlock.Statements) {
    if ($node -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}
function Get-CimInstance { }
function Get-ScheduledTask { [pscustomobject]@{ TaskPath='\'; TaskName='MeshletAgentDeploy'; State=$script:taskState } }
function Disable-ScheduledTask { process { $script:taskState = 'Disabled' } }
function Remove-ItemProperty { }
function Get-Process {
    param($Name)
    if ($Name -eq 'meshlet-agent') {
        [pscustomobject]@{ Path=$agentExe; Id=1 }
        if ($script:active) { [pscustomobject]@{ Path=$oldExe; Id=2 } }
    }
}
function Stop-Process {
    process {
        if ($_.Id -ne 2) { throw 'Stopped machine agent' }
        $script:active = $false
    }
}
$original = $env:LOCALAPPDATA
$root = Join-Path ([IO.Path]::GetTempPath()) ('meshlet-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
try {
    $env:LOCALAPPDATA = $root
    $legacyDir = Join-Path $root 'meshlet'
    $agentExe = Join-Path $root 'machine\meshlet-agent.exe'
    $oldExe = Join-Path $legacyDir 'meshlet-agent.exe'
    $null = New-Item -ItemType Directory -Path "$legacyDir\tray","$legacyDir\state"
    $files = @($oldExe, "$legacyDir\tray\meshlet-tray.exe", "$legacyDir\meshlet-tray-host.exe")
    $retained = @("$legacyDir\agent.key", "$legacyDir\agent.toml", "$legacyDir\state\device_token")
    foreach ($file in ($files + $retained)) { Set-Content -LiteralPath $file -Value $file }
    $script:taskState = 'Ready'
    $script:active = $true
    $backups = @{}
    Converge-LegacyInstall $backups
    Converge-LegacyInstall $backups
    if ($script:active -or $script:taskState -ne 'Disabled') { throw 'Legacy launcher still active' }
    if ($backups.Count -ne $files.Count) { throw 'Unexpected backup count' }
    foreach ($file in $files) {
        if ((Test-Path $file) -or (Get-Content $backups[$file]) -ne $file) { throw "Failed to retire $file" }
    }
    foreach ($file in $retained) {
        if ((Get-Content $file) -ne $file) { throw "Changed $file" }
    }
    Restore-LegacyFiles $backups
    foreach ($file in $files) {
        if ($file -eq "$legacyDir\meshlet-tray-host.exe") {
            if (Test-Path $file) { throw 'Rollback resurrected the retired tray host' }
            continue
        }
        if ((Get-Content $file) -ne $file) { throw "Failed to restore $file" }
    }
    Write-Host 'Legacy cleanup tests passed'
} finally {
    $env:LOCALAPPDATA = $original
    if ((Resolve-Path -LiteralPath $root).Path -eq $root) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
