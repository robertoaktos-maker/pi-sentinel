# 🛡️ Pi-Sentinel v10.0 — Home-Lab SOC Profissional em Raspberry Pi 3B

> **Transforme um Raspberry Pi 3B (< 1 GB de RAM) em um Home-Lab SOC completo e endurecido: Motor de Correlação + MITRE ATT&CK + Gestão de Casos (MTTD/MTTR), SIEM Leve (Syslog UDP + Micro-Agente Windows EDR + Exportação CEF/JSONL), Governança SOC (RBAC, 2FA TOTP, Sessões Revogáveis, Audit Log SHA-256 e HTTPS nativo), Quarentena L2, Honeypot, Radar Wi-Fi WIDS, AdGuard DNS e Analista IA.**

Desenvolvido por **Roberto Felix Vieira** • Arquitetura ultra-enxuta em **Python stdlib + SQLite WAL + FastAPI/Uvicorn** (apenas 3 dependências pip, ~460+ MB de RAM livre em **Raspberry Pi 3 Model B / Debian 13 `aarch64`**).

---

## ✨ Pilares de SOC Profissional (v10.0)

### 1. 🔐 Governança & Hardening do Próprio SOC
- **Zero senha padrão:** instalações novas iniciam em modo **First-Run Setup obrigatório** exigindo senha forte (mín. 10 caracteres combinando letras e números/símbolos), com migração automática para instalações legadas.
- **RBAC real (3 papéis):** `admin` (governança total), `analyst` (operação SOC, triagem, contenção, auditoria) e `viewer` (somente leitura para telas/monitores).
- **Sessões revogáveis no SQLite (`jti`) + 2FA TOTP (RFC 6238)** em Python puro (compatível com Google Authenticator, Bitwarden e Authy).
- **Audit Log imutável com Hash Chain SHA-256 (`/api/audit` e `/api/audit/verify`):** encadeia `prev_hash` → `entry_hash` em cada ação crítica, detectando qualquer adulteração ou deleção manual no banco.
- **Hardening HTTP + CSRF + HTTPS nativo (0 MB RAM extra):** headers `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy`, `HSTS`, cookie `Secure` automático, proteção CSRF por `Origin`/`Referer` e script `scripts/setup-tls.sh` para TLS nativo direto no Uvicorn.
- **Separação de privilégios:** `systemd/pi-sentinel.service` endurecido + daemon auxiliar `app/priv_helper.py` (`systemd/pi-sentinel-priv.service`) com allowlist estrita sobre Unix socket `0660`.

### 2. 🧠 Centro SOC — Motor de Correlação, MITRE ATT&CK & Casos (MTTD / MTTR)
- **Mapeamento MITRE ATT&CK nativo** (extensível via `data/soc_rules.json`) cobrindo `T1046` (Port Scan/Honeypot), `T1557.002` (ARP Spoofing), `T1110` (Brute Force), `T1071.004` (DNS C2/Malware), `T1498` (Wi-Fi Deauth Flood), `T1557` (Evil Twin), `T1190` (UPnP/Portas Críticas), `T1136.001`/`T1098`/`T1543.003` (Persistência Windows).
- **Correlação multi-sensor em janela deslizante:** múltiplos alertas sobre o mesmo IP/MAC/host viram **1 único Caso SOC (`soc_cases`)** com escalonamento automático de risco (`0–100`) e severidade.
- **Ciclo de vida & KPIs reais de SOC:** `Novo → Triagem → Contido → Resolvido (VP) / Falso Positivo (FP)`, notas do analista e cálculo automático de **MTTD**, **MTTR**, **Taxa VP/FP** e **Top Técnicas MITRE**.

### 3. 📡 SIEM Leve — Receptor Syslog + Micro-Agente Windows EDR + Exportação CEF/JSONL
- **Receptor Syslog UDP (`:1514`, RFC 3164 & RFC 5424):** recebe logs de roteadores (MikroTik, OpenWrt, Asus, TP-Link), switches, NAS e servidores Linux, detectando força bruta, port scans e escalação de privilégio automaticamente.
- **Micro-Agente Endpoint Windows (`watchdog/pi_watchdog.py`):** além do heartbeat e Speedtest Gigabit, coleta eventos críticos do Event Log do Windows (`4625`, `4720`, `4732`, `7045`, `4698`) e envia via `X-Watchdog-Token` para `/api/siem/endpoint-events`.
- **Exportação padrão de mercado:** `GET /api/siem/export?format=cef` (**Common Event Format**) e `format=jsonl` para integração com Wazuh, Splunk, Grafana ou ELK.

### 4. 🔒 Defesa Ativa, Deception, WIDS, DNS & Auditoria da LAN
- **Quarentena L2 (IPv4 + IPv6) & Portal Cativo (`:80`):** UFW seletivo, Micro-DNS Sinkhole (`:5354`), trava anti-autobloqueio e auto-quarentena por Honeypot.
- **Honeypot interno (`2222`, `2323`, `8088`), ARP Spoofing Guard, Radar Wi-Fi Passivo (`wlan1` 802.11 WIDS)** e **Auditor de Vulnerabilidades (UPnP/IGD + portas de risco)**.
- **AdGuard Home Anti-Malware/Phishing**, **Analista IA (Gemini / Groq / OpenAI / Ollama)** com isolamento contra prompt injection, **Telegram interativo**, **Alexa**, **Câmeras RTSP + Vision**, **NAS USB**, **Backup automático** e **Tailscale VPN**.

---

## 🏗️ Estrutura do Repositório

```text
pi-sentinel/
├── app/                     # Backend FastAPI + motor SOC/SIEM (Python 3.11+)
│   ├── main.py              # API principal, middleware RBAC/CSRF/Headers e rotas SOC/SIEM
│   ├── auth.py              # RBAC, sessões revogáveis, 2FA TOTP (RFC 6238) e CSRF
│   ├── db.py                # SQLite WAL: usuários, sessões, audit_log SHA-256, soc_cases e siem_events
│   ├── soc_engine.py        # Motor de correlação multi-sensor, MITRE ATT&CK e KPIs (MTTD/MTTR)
│   ├── siem_collector.py    # Receptor Syslog UDP, ingestão Endpoint EDR e exportação CEF/JSONL
│   ├── priv_helper.py       # Micro-daemon privilegiado com allowlist estrita (Unix socket 0660)
│   ├── quarantine.py        # Quarentena L2 (NAT IPv4/IPv6), Micro-DNS :5354, Portal :80 e Raio-X
│   ├── vuln_auditor.py      # Detector UPnP/IGD no roteador + auditoria de vulnerabilidades LAN
│   ├── lan_watcher.py       # Descoberta LAN + Watcher DNS Anti-Malware/Phishing (AdGuard API)
│   ├── honeypot.py          # Portas-isca 2222 / 2323 / 8088 com Auto-Quarentena
│   ├── arp_guard.py         # Defesa ARP Spoofing / MITM do roteador
│   ├── wifi_wids.py         # Radar Wi-Fi passivo em modo monitor (wlan1)
│   ├── ai_analyst.py        # Analista IA (Gemini / Groq / OpenAI / Ollama) + alertas Telegram
│   └── static/              # Interface Web PWA (Centro SOC, Governança RBAC/2FA/Audit e Avatar IA)
├── tests/                   # Suíte de testes automatizados (stdlib unittest, zero deps)
│   ├── test_soc_security.py         # Auth, First-Run Setup, RBAC, Sessões, TOTP, CSRF, Audit Chain e PrivHelper
│   └── test_soc_engine_and_siem.py  # Correlação, MITRE ATT&CK, MTTD/MTTR, Syslog, EDR e Export CEF/JSONL
├── watchdog/                # Vigia externo + Micro-Agente EDR Windows + Speedtest Gigabit
├── hardening/               # Templates de blindagem (SSH key-only, sysctl, Fail2ban)
├── systemd/                 # Units systemd hardened (pi-sentinel, TLS drop-in, priv_helper, USB)
├── scripts/                 # Scripts de deploy, HTTPS nativo (setup-tls.sh) e montagem USB
└── requirements.txt         # Apenas 3 dependências: fastapi, uvicorn, pydantic
```

---

## 🚀 Instalação, HTTPS e Testes

### 1. Instalar no Raspberry Pi (Debian / Raspberry Pi OS 64-bit)
```bash
sudo git clone https://github.com/robertoaktos-maker/pi-sentinel.git /opt/pi-sentinel
cd /opt/pi-sentinel
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

sudo cp systemd/pi-sentinel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pi-sentinel.service
```

### 2. Ativar HTTPS nativo (0 MB RAM extra no Pi 3B)
```bash
sudo bash /opt/pi-sentinel/scripts/setup-tls.sh 192.168.0.102
```
Instale `/opt/pi-sentinel/data/tls/pi-sentinel-ca.crt` uma única vez na raiz confiável do Windows (`certutil -addstore -f Root pi-sentinel-ca.crt`) ou Android para obter cadeado verde na LAN.

### 3. Configurar Syslog e Micro-Agente Windows EDR
- **Roteador / Firewall / Linux:** aponte o envio de Syslog remoto para `UDP <IP_DO_PI>:1514`.
- **Windows (`watchdog/`):** copie `watchdog/watchdog_config.example.json` para `watchdog/watchdog_config.json`, preencha `pi_ip` e `watchdog_token`, e execute `watchdog/registrar-inicio-windows.ps1`.

### 4. Executar a suíte de testes automatizados
```bash
python -m unittest discover -s tests -v
```

---

## 📄 Licença

Distribuído sob a licença **MIT**. Veja o arquivo [LICENSE](LICENSE) para mais detalhes.
