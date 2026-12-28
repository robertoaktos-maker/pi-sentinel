#!/usr/bin/env bash
# Pi-Sentinel SOC — Native HTTPS/TLS Setup for Raspberry Pi 3B (0 MB extra RAM)
# Generates a local Root CA + SAN server certificate for Uvicorn (--ssl-certfile / --ssl-keyfile).
# Usage: sudo bash scripts/setup-tls.sh [LAN_IP]
set -euo pipefail

PI_DIR="${PI_SENTINEL_DIR:-/opt/pi-sentinel}"
TLS_DIR="${PI_DIR}/data/tls"
CA_KEY="${TLS_DIR}/pi-sentinel-ca.key"
CA_CRT="${TLS_DIR}/pi-sentinel-ca.crt"
SRV_KEY="${TLS_DIR}/server.key"
SRV_CSR="${TLS_DIR}/server.csr"
SRV_CRT="${TLS_DIR}/server.crt"
EXT_CFG="${TLS_DIR}/server-san.cnf"

LAN_IP="${1:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
if [[ "${LAN_IP}" == "--disable" ]]; then
  echo "Desativando HTTPS nativo e restaurando HTTP (:8000)..."
  rm -f /etc/systemd/system/pi-sentinel.service.d/tls.conf
  systemctl daemon-reload
  systemctl restart pi-sentinel.service
  echo "HTTP restaurado em http://192.168.0.102:8000"
  exit 0
fi
LAN_IP="${LAN_IP:-192.168.0.102}"
HOST_SHORT="$(hostname -s 2>/dev/null || echo 'pi-sentinel')"
TS_IP="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"

mkdir -p "${TLS_DIR}"
chmod 755 "${TLS_DIR}"

# 1. Create RFC 5280 / OpenSSL 3 compliant local Root CA (ECDSA P-256, 10 years)
NEED_CA=0
if [[ ! -f "${CA_KEY}" || ! -f "${CA_CRT}" ]]; then
  NEED_CA=1
elif ! openssl x509 -in "${CA_CRT}" -noout -text 2>/dev/null | grep -q "Certificate Sign"; then
  echo "[1/4] CA local antiga sem extensão keyUsage=keyCertSign — regenerando CA compatível com OpenSSL 3..."
  NEED_CA=1
fi

if [[ "${NEED_CA}" -eq 1 ]]; then
  echo "[1/4] Gerando Autoridade Certificadora local (Pi-Sentinel Local CA — X.509 v3)..."
  openssl ecparam -name prime256v1 -genkey -noout -out "${CA_KEY}"
  chmod 600 "${CA_KEY}"
  openssl req -x509 -new -nodes -key "${CA_KEY}" -sha256 -days 3650 \
    -subj "/CN=Pi-Sentinel SOC Local CA/O=Pi-Sentinel Home-Lab SOC" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "${CA_CRT}"
  chmod 644 "${CA_CRT}"
else
  echo "[1/4] CA local X.509 v3 já existe em ${CA_CRT} (reutilizando)."
fi

# 2. Build SubjectAltName extension file
echo "[2/4] Gerando certificado TLS do servidor para IP=${LAN_IP}, Host=${HOST_SHORT}.local..."
{
  echo "basicConstraints=CA:FALSE"
  echo "keyUsage=digitalSignature,keyEncipherment"
  echo "extendedKeyUsage=serverAuth"
  echo "subjectAltName=@alt_names"
  echo ""
  echo "[alt_names]"
  echo "DNS.1=localhost"
  echo "DNS.2=${HOST_SHORT}"
  echo "DNS.3=${HOST_SHORT}.local"
  echo "IP.1=127.0.0.1"
  echo "IP.2=${LAN_IP}"
  if [[ -n "${TS_IP}" ]]; then
    echo "IP.3=${TS_IP}"
  fi
} > "${EXT_CFG}"

# 3. Generate server key + CSR + signed certificate (825 days)
openssl ecparam -name prime256v1 -genkey -noout -out "${SRV_KEY}"
chmod 600 "${SRV_KEY}"
openssl req -new -key "${SRV_KEY}" \
  -subj "/CN=${LAN_IP}/O=Pi-Sentinel SOC" \
  -out "${SRV_CSR}"
openssl x509 -req -in "${SRV_CSR}" -CA "${CA_CRT}" -CAkey "${CA_KEY}" -CAcreateserial \
  -out "${SRV_CRT}" -days 825 -sha256 -extfile "${EXT_CFG}"
chmod 644 "${SRV_CRT}"
rm -f "${SRV_CSR}" "${EXT_CFG}"

# 4. Install systemd TLS drop-in
echo "[3/4] Instalando drop-in TLS no systemd..."
mkdir -p /etc/systemd/system/pi-sentinel.service.d
cp "${PI_DIR}/systemd/pi-sentinel-tls.conf" /etc/systemd/system/pi-sentinel.service.d/tls.conf
systemctl daemon-reload
systemctl restart pi-sentinel.service

echo "[4/4] Concluído!"
echo ""
echo "Painel HTTPS ativo em: https://${LAN_IP}:8000"
if [[ -n "${TS_IP}" ]]; then
  echo "Via Tailscale HTTPS:   https://${TS_IP}:8000"
fi
echo ""
echo "Para eliminar o aviso do navegador (cadeado verde), instale a CA local UMA VEZ:"
echo "  Arquivo CA: ${CA_CRT}"
echo "  Windows:    certutil -addstore -f Root pi-sentinel-ca.crt  (como Administrador)"
echo "  Android:    Configurações -> Segurança -> Criptografia e credenciais -> Instalar certificado -> Certificado CA"
