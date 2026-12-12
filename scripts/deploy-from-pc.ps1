<#
.SYNOPSIS
    Syncs Pi-Sentinel application files to the Raspberry Pi 3 and restarts the service.
#>
param(
    [string]$PiHost = "192.168.0.100",
    [string]$PiUser = "pi",
    [string]$KeyPath = "$env:USERPROFILE\.ssh\id_ed25519"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "Sincronizando Pi-Sentinel para ${PiUser}@${PiHost}:/opt/pi-sentinel ..."
scp -i $KeyPath -r "$Root\app" "$Root\requirements.txt" "${PiUser}@${PiHost}:/opt/pi-sentinel/"
Write-Host "Reiniciando servico pi-sentinel..."
ssh -i $KeyPath "${PiUser}@${PiHost}" "sudo systemctl restart pi-sentinel.service && systemctl is-active pi-sentinel.service"
Write-Host "Pronto! Painel: http://${PiHost}:8000"
