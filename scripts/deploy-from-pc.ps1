<#
.SYNOPSIS
    Syncs Pi-Sentinel v10.0 SOC files from E:\pi-sentinel to the Raspberry Pi 3 and restarts the service.
#>
param(
    [string]$PiHost = "192.168.0.102",
    [string]$PiUser = "vision",
    [string]$KeyPath = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if (-not $KeyPath) {
    $LocalKey = Join-Path $Root ".pi-local\id_ed25519"
    $UserKey = Join-Path $env:USERPROFILE ".ssh\id_ed25519"
    if (Test-Path $LocalKey) {
        $KeyPath = $LocalKey
    } else {
        $KeyPath = $UserKey
    }
}

if (-not (Test-Path $KeyPath)) {
    throw "Chave SSH não encontrada em '$KeyPath'. Coloque sua chave em '$Root\.pi-local\id_ed25519' ou passe -KeyPath."
}

Write-Host "Sincronizando Pi-Sentinel v10.0 SOC para ${PiUser}@${PiHost}:/opt/pi-sentinel ..."
scp -i $KeyPath -r "$Root\app" "$Root\scripts" "$Root\systemd" "$Root\tests" "$Root\requirements.txt" "${PiUser}@${PiHost}:/opt/pi-sentinel/"
Write-Host "Atualizando unit systemd e reiniciando servico pi-sentinel..."
ssh -i $KeyPath "${PiUser}@${PiHost}" "sudo cp /opt/pi-sentinel/systemd/pi-sentinel.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl restart pi-sentinel.service && systemctl is-active pi-sentinel.service"
Write-Host "Pronto! Painel SOC: http://${PiHost}:8000 (ou https://${PiHost}:8000 se TLS ativo)"
