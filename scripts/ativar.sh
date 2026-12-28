#!/usr/bin/env bash
# Pi-Sentinel v10.0 SOC — Ativação única (hardening systemd + restart + deploy futuro sem senha)
# Uso: sudo /opt/pi-sentinel/scripts/ativar.sh [--tls]
set -euo pipefail

PI_DIR="/opt/pi-sentinel"

echo "[1/4] Ajustando permissões em ${PI_DIR}..."
chown vision:vision "${PI_DIR}/README.md" 2>/dev/null || true
chmod 755 "${PI_DIR}/app" "${PI_DIR}/scripts" "${PI_DIR}/systemd" "${PI_DIR}/tests" "${PI_DIR}/app/static"
chmod +x "${PI_DIR}/scripts/setup-tls.sh" "${PI_DIR}/scripts/ativar.sh"

echo "[2/4] Instalando unit systemd endurecida..."
cp "${PI_DIR}/systemd/pi-sentinel.service" /etc/systemd/system/pi-sentinel.service
systemctl daemon-reload

echo "[3/4] Configurando sudo restrito para deploys futuros (somente pi-sentinel)..."
SUDO_TMP="/tmp/pi-sentinel-deploy.sudoers"
cat > "${SUDO_TMP}" <<'EOF'
vision ALL=(root) NOPASSWD: /usr/bin/systemctl restart pi-sentinel.service, /usr/bin/systemctl restart pi-sentinel, /usr/bin/systemctl daemon-reload, /usr/bin/cp /opt/pi-sentinel/systemd/pi-sentinel.service /etc/systemd/system/pi-sentinel.service, /usr/bin/bash /opt/pi-sentinel/scripts/setup-tls.sh *
EOF
if visudo -cf "${SUDO_TMP}" >/dev/null 2>&1; then
  install -m 0440 -o root -g root "${SUDO_TMP}" /etc/sudoers.d/pi-sentinel-deploy
fi
rm -f "${SUDO_TMP}"

if [[ "${1:-}" == "--tls" ]]; then
  echo "[4/4] Ativando HTTPS nativo e reiniciando Pi-Sentinel..."
  bash "${PI_DIR}/scripts/setup-tls.sh" 192.168.0.102
else
  echo "[4/4] Reiniciando Pi-Sentinel v10.0 SOC..."
  systemctl restart pi-sentinel.service
fi

echo "STATUS: $(systemctl is-active pi-sentinel.service)"
echo "PRONTO! Pi-Sentinel v10.0 SOC rodando!"
