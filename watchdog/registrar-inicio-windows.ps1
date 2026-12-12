<#
.SYNOPSIS
    Registra o Vigia Externo do Pi-Sentinel para iniciar automaticamente em segundo plano no login do Windows.
#>
$ErrorActionPreference = "Stop"
$ScriptPath = Join-Path $PSScriptRoot "pi_watchdog.py"
$Pythonw = (Get-Command pythonw -ErrorAction SilentlyContinue).Source
if (-not $Pythonw) {
    $Pythonw = (Get-Command python).Source
}

$Action = New-ScheduledTaskAction -Execute $Pythonw -Argument "`"$ScriptPath`"" -WorkingDirectory $PSScriptRoot
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName "PiSentinel-PC-Watchdog" -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "Tarefa 'PiSentinel-PC-Watchdog' registrada! Iniciando agora..."
Start-ScheduledTask -TaskName "PiSentinel-PC-Watchdog"
Write-Host "Vigia Externo ativo em segundo plano. Logs em: $(Join-Path $PSScriptRoot 'watchdog.log')"
