<#
.SYNOPSIS
  Registers (or updates) the two local-factory scheduler tasks. PLAN-ONLY unless -Apply is given.

.DESCRIPTION
  CDB-APEX-FACTORY-FAST-V1   every 5 min   `tick --lane fast`   (watchdog, task health; short)
  CDB-APEX-FACTORY-CYCLE-V1  every 15 min  `tick --lane cycle`  (the 4-hour cycle; may run for hours)

  Two tasks so a long cycle can never starve the freshness watchdog. MultipleInstances = IgnoreNew keeps each
  lane single-instance; the factory's own file locks add defence in depth. StartWhenAvailable gives missed-run
  catch-up after sleep/shutdown; the factory itself decides what is due from durable state.

  Safety: this script only touches tasks named CDB-APEX-FACTORY-*. It never edits, deletes or re-credentials any
  other CDB-APEX-* task, never stores a password, never changes release authority and never changes power settings.

.PARAMETER RepoRoot  Folder containing ops\local_factory and config\ (e.g. a `git archive` extract).
.PARAMETER RunAsUser Account for the tasks, e.g. DESKTOP-4DDNSCQ\CDB-APEX-Worker (non-admin). Required with -Apply.
.PARAMETER Interactive  Register for the CURRENT user at limited privilege with NO stored password ("run only when user is logged
                   on": survives screen lock and sleep, stops at logoff/reboot). Use when the worker password is not at hand.
.PARAMETER Apply     Actually register. You are prompted for that account's password once; it is not stored by this script.
.PARAMETER WakeToRun Allow the tasks to wake the computer from sleep.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$RepoRoot,
    [string]$PythonExe = 'C:\Program Files\CDB-APEX-Python314\python.exe',
    [string]$DataDir = '',
    [string]$RunAsUser = '',
    [switch]$Apply,
    [switch]$Interactive,
    [switch]$WakeToRun
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Cli = Join-Path $RepoRoot 'ops\local_factory\cli.py'
$Registry = Join-Path $RepoRoot 'config\factory\jobs.json'
foreach ($p in @($PythonExe, $Cli, $Registry)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "MISSING: $p" }
}
if ($Interactive -and $RunAsUser) { throw 'use either -Interactive or -RunAsUser, not both' }
if ($Apply -and -not $RunAsUser -and -not $Interactive) { throw '-RunAsUser or -Interactive is required with -Apply' }
if ($Interactive) { $RunAsUser = "$env:USERDOMAIN\$env:USERNAME" }
if (-not $DataDir -and $RunAsUser) {
    $short = ($RunAsUser -split '\\')[-1]
    $DataDir = "C:\Users\$short\AppData\Local\CDB-FACTORY"
}

$lanes = @(
    @{ Lane = 'fast';  Name = 'CDB-APEX-FACTORY-FAST-V1';  EveryMin = 5;  LimitMin = 20 },
    @{ Lane = 'cycle'; Name = 'CDB-APEX-FACTORY-CYCLE-V1'; EveryMin = 15; LimitMin = 360 }
)

"== PLAN (nothing is changed unless -Apply) =="
"Python : $PythonExe"
"Factory: $Cli"
"Data   : $(if ($DataDir) { $DataDir } else { '(default per-user location)' })"
"RunAs  : $(if ($RunAsUser) { $RunAsUser } else { '(not set)' })$(if ($Interactive) { '  [interactive: runs only while this user is logged on; no password stored]' })"
foreach ($l in $lanes) {
    $dataArg = if ($DataDir) { " --data `"$DataDir`"" } else { '' }
    $args_ = "-I -B `"$Cli`" --repo `"$RepoRoot`"$dataArg tick --lane $($l.Lane)"
    "  {0}: every {1} min, limit {2} min :: python {3}" -f $l.Name, $l.EveryMin, $l.LimitMin, $args_
}

if (-not $Apply) { "`nPLAN ONLY. Re-run with -Apply -RunAsUser <account> to register."; return }

if ($DataDir) {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    if (-not $Interactive) { & icacls.exe $DataDir /grant "${RunAsUser}:(OI)(CI)M" | Out-Null }
}
$cred = $null
if (-not $Interactive) {
    $cred = Get-Credential -UserName $RunAsUser -Message 'Password for the factory scheduler account (not stored)'
}
try {
    foreach ($l in $lanes) {
        if ($l.Name -notlike 'CDB-APEX-FACTORY-*') { throw 'refusing to touch a task outside CDB-APEX-FACTORY-*' }
        $dataArg = if ($DataDir) { " --data `"$DataDir`"" } else { '' }
        $action = New-ScheduledTaskAction -Execute $PythonExe -WorkingDirectory $RepoRoot `
            -Argument "-I -B `"$Cli`" --repo `"$RepoRoot`"$dataArg tick --lane $($l.Lane)"
        $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).Date.AddMinutes(1)) `
            -RepetitionInterval (New-TimeSpan -Minutes $l.EveryMin) -RepetitionDuration (New-TimeSpan -Days 3650)
        $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes $l.LimitMin) `
            -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        if ($WakeToRun) { $set.WakeToRun = $true }
        if ($Interactive) {
            $principal = New-ScheduledTaskPrincipal -UserId $RunAsUser -LogonType Interactive -RunLevel Limited
            Register-ScheduledTask -TaskName $l.Name -Action $action -Trigger $trigger -Settings $set `
                -Principal $principal -Force | Out-Null
        } else {
            Register-ScheduledTask -TaskName $l.Name -Action $action -Trigger $trigger -Settings $set `
                -User $RunAsUser -Password $cred.GetNetworkCredential().Password -RunLevel Limited -Force | Out-Null
        }
        "REGISTERED $($l.Name)"
    }
} finally {
    $cred = $null
}
"DONE. Verify with: Get-ScheduledTask CDB-APEX-FACTORY-* | Get-ScheduledTaskInfo"
