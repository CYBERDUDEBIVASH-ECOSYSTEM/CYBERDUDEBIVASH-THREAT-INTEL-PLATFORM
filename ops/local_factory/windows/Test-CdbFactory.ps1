<#
.SYNOPSIS  Host smoke test for the local factory. Read-only; uses a throw-away data directory by default.
.EXAMPLE   .\Test-CdbFactory.ps1 -RepoRoot C:\CDB\factory-main
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$RepoRoot,
    [string]$PythonExe = 'C:\Program Files\CDB-APEX-Python314\python.exe',
    [string]$DataDir = (Join-Path ([IO.Path]::GetTempPath()) ('cdb-factory-smoke-' + [guid]::NewGuid().ToString('N'))),
    [switch]$Network
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Cli = Join-Path $RepoRoot 'ops\local_factory\cli.py'
$fail = 0
function Step([string]$name, [scriptblock]$body) {
    "--- $name"
    & $body
    if ($LASTEXITCODE -ne 0) { "FAIL: $name (exit $LASTEXITCODE)"; $script:fail++ } else { "PASS: $name" }
}
Step 'validate registry'   { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir validate }
Step 'selftest'            { if ($Network) { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir selftest --network } else { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir selftest } }
Step 'dry-run fast lane'   { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir tick --lane fast --dry-run }
Step 'dry-run cycle lane'  { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir tick --lane cycle --dry-run }
Step 'task-health job (reads existing CDB-APEX tasks, read-only)' { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir run automation-task-health }
Step 'status'              { & $PythonExe -I -B $Cli --repo $RepoRoot --data $DataDir status }
"Throw-away data dir: $DataDir (safe to delete)"
if ($fail -eq 0) { 'FACTORY_SMOKE_PASS' } else { "FACTORY_SMOKE_FAIL ($fail)"; exit 1 }
