# 🛡️ Pi-Sentinel v9.0 — Sentinela Residencial de Cibersegurança com IA

> **Transforme um Raspberry Pi 3B (< 1 GB de RAM) em um SOC / Appliance completo de defesa de rede local, DNS anti-phishing, Quarentena em Camada 2 com Portal Cativo, Honeypot, Radar Wi-Fi Passivo e Avatar Interativo de IA.**

Desenvolvido por **Roberto Felix Vieira** • Otimizado para rodar 24/7 com ~470+ MB de RAM livre em **Raspberry Pi 3 Model B (Debian 13 `aarch64`)** + painel dedicado em tela cheia para smartphone Android/mesa.

---

## ✨ Principais Recursos

### 1. 🔒 Quarentena Inteligente (Camada 2 IPv4 + IPv6) & Portal Cativo (Porta `80`)
- **Bloqueio 1-clique** para qualquer dispositivo suspeito na rede local (`🔒 Quarentena` / `✅ Liberar`).
- **Micro-DNS Sinkhole embutido (`:5354`) + NAT `REDIRECT` por MAC (`iptables` / `ip6tables`):** intercepta consultas DNS do aparelho bloqueado em **IPv4 e IPv6** (~1 ms), bloqueia *iCloud Private Relay* (`NXDOMAIN` em `mask.icloud.com`), zera registros `AAAA`/`HTTPS` e redireciona sites HTTP e testes de **Portal Cativo (Android, iOS e Windows)** para uma tela HTML personalizada do **Pi-Sentinel** (com contador de visualizações).
- **UFW seletivo:** bloqueia acesso do IP em quarentena aos serviços sensíveis do Pi (`SSH`, `Samba`, `AdGuard UI`, `Pi-Sentinel UI`, `FileBrowser`), mantendo apenas DNS e Portal de aviso ativos.
- **Trava anti-autobloqueio:** impede bloquear o próprio Pi, o roteador, o PC Watchdog ou a sessão atual.

### 2. 🎯 Honeypot Interno + Auto-Quarentena + Defesa ARP / Wi-Fi WIDS
- **LAN Honeypot (`2222` SSH falso, `2323` Telnet falso, `8088` HTTP Admin falso):** captura tentativas de varredura/movimento lateral, registra payload sanitizado e coloca automaticamente dispositivos não confiáveis em quarentena.
- **ARP Spoofing / MITM Guard:** monitora integridade do MAC do roteador/gateway contra ataques MITM.
- **Radar Wi-Fi Passivo (`wlan1` em modo monitor 2.4/5 GHz):** inventário de BSSIDs confiáveis e detecção de *Evil Twin* e *Deauth Flood*.

### 3. 🌐 Blindagem DNS Anti-Malware & Anti-Phishing (AdGuard Home)
- Integração nativa com **AdGuard Home** (Safe Browsing, **HaGeZi Threat Intelligence**, **Phishing Army**, **AdGuard DNS**, **DoH Anti-Malware** via Cloudflare Security + Quad9).
- **Watcher de Ameaças DNS em Tempo Real (ciclo de `20s`):** detecta bloqueios por Safe Browsing, feeds de malware/phishing e bloqueios upstream (`0.0.0.0` / `::`), identificando o dispositivo pelo nome em IPv4 e IPv6 sem gerar spam com bloqueios comuns de anúncios.

### 4. 🔍 Auditor de Vulnerabilidades da Casa (UPnP + PCs + Câmeras IP + IoT)
- **Detector UPnP/IGD no Roteador:** verifica via SSDP + SOAP se há portas abertas/mapeadas para a internet automaticamente por câmeras, consoles ou dispositivos IoT.
- **Auditoria da LAN sob demanda e semanal automática:** testa portas de risco (`Telnet 23`, `FTP 21`, `RDP 3389`, `VNC 5900`, `ADB Android 5555`, `RTSP 554` sem autenticação, `SMB 445`, etc.) e calcula um **Score de Segurança da Casa (`0–100`)**.
- **Raio-X Profundo por IP:** TTL/sistema operacional, detecção de MAC privado/aleatório, portas assinatura, histórico DNS no AdGuard e **Dossiê Forense com IA (Gemini)**.

### 5. 🤖 Avatar Interativo de IA (7 Poses + Voz `pt-BR`) & Speedtest Gigabit Delegado
- **7 expressões/poses animadas** (`idle`, `analyzing`, `camera`, `speedtest`, `warning`, `anomaly`, `success`) com narração opcional por voz (`pt-BR`) e modo **Tela Cheia** para painéis de mesa (ex.: celular Android dedicado).
- **Speedtest Gigabit Híbrido (`500+ Mbps`):** supera o limite de `100 Mbps` da Ethernet do Pi 3B delegando o teste com segurança (via token autenticado, zero portas abertas no PC) ao **Watchdog Windows (`watchdog/pi_watchdog.py`)**, com fallback automático para o Pi 3B quando o PC está desligado.

### 6. 📲 Telegram Inteligente (Anti-Spam) + Relatório Diário + Câmeras + NAS USB
- **Política "Somente Intervenção Real":** alertas imediatos no Telegram apenas para incidentes críticos reais (Honeypot, ARP/MITM, Força Bruta, serviço crítico parado, hardware em risco, vulnerabilidade crítica). Eventos rotineiros e bloqueios já resolvidos entram em **1 Relatório Diário consolidado** (padrão `09:00`).
- **Bot interativo no Telegram**, monitoramento de **Câmeras IP (RTSP + Gemini Vision)**, **NAS USB Plug-and-Play (Samba + FileBrowser)**, **Wake-on-LAN**, **Modo Foco**, **Backup automático** e integração com **Tailscale VPN**.

---

## 🏗️ Estrutura do Repositório

```text
pi-sentinel/
├── app/                     # Backend FastAPI + módulos de defesa (Python 3.11+)
│   ├── main.py              # API principal, autenticação, middleware e política Telegram
│   ├── quarantine.py        # Quarentena L2 (NAT IPv4/IPv6), Micro-DNS :5354, Portal :80 e Raio-X
│   ├── vuln_auditor.py      # Detector UPnP/IGD no roteador + auditoria de vulnerabilidades LAN
│   ├── lan_watcher.py       # Descoberta LAN + Watcher DNS Anti-Malware/Phishing (AdGuard API)
│   ├── honeypot.py          # Portas-isca 2222 / 2323 / 8088 com Auto-Quarentena
│   ├── arp_guard.py         # Defesa ARP Spoofing / MITM do roteador
│   ├── wifi_wids.py         # Radar Wi-Fi passivo em modo monitor (wlan1)
│   ├── speed_public_ip.py   # Speedtest Gigabit delegado + monitor de IP público
│   ├── ai_analyst.py        # Analista IA (Gemini / Groq / OpenAI / Ollama) + alertas Telegram
│   └── static/              # Interface Web PWA + Avatar Interativo (7 poses + CSS/JS)
├── watchdog/                # Vigia externo para PC Windows Gigabit (speedtest + heartbeat)
├── hardening/               # Templates de blindagem (SSH key-only, sysctl, Fail2ban)
├── systemd/                 # Units systemd (pi-sentinel, filebrowser, USB mount, nmbd wait)
├── udev/                    # Regra udev de automontagem USB plug-and-play
├── scripts/                 # Scripts auxiliares (deploy e montagem USB com flock)
└── requirements.txt         # Dependências Python minimalistas
```

---

## 🚀 Instalação Rápida no Raspberry Pi (Debian / Raspberry Pi OS 64-bit)

```bash
# 1. Clonar e preparar ambiente Python
sudo git clone https://github.com/robertoaktos-maker/pi-sentinel.git /opt/pi-sentinel
cd /opt/pi-sentinel
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Instalar serviço systemd
sudo cp systemd/pi-sentinel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pi-sentinel.service
```

Acesse **`http://<IP_DO_PI>:8000`** no navegador para configurar sua senha, AdGuard Home, chave da IA (Gemini/OpenAI/Groq/Ollama), Telegram e SSIDs confiáveis.

### Configurar o Watchdog Gigabit no Windows (opcional)
1. Copie `watchdog/watchdog_config.example.json` para `watchdog/watchdog_config.json`.
2. Preencha `pi_ip` e o `watchdog_token` exibido no painel do Pi-Sentinel.
3. Execute `watchdog/registrar-inicio-windows.ps1` para iniciar automaticamente em segundo plano.

### Hardening recomendado (templates incluídos em `hardening/`)
- **SSH somente por chave:** `hardening/01-pi-sentinel-hardening.conf` → `/etc/ssh/sshd_config.d/`
- **Kernel sysctl seguro (compatível com Tailscale):** `hardening/99-pi-sentinel-security.conf` → `/etc/sysctl.d/`
- **Fail2ban (`systemd` backend):** `hardening/fail2ban-jail.local` → `/etc/fail2ban/jail.local`
- **Firewall UFW (IPv4 + IPv6):** política padrão `deny incoming`, liberando apenas LAN (`192.168.0.0/24`), link-local IPv6 (`fe80::/10`) para DNS/mDNS e `tailscale0`.

---

## 📄 Licença

Distribuído sob a licença **MIT**. Veja o arquivo [LICENSE](LICENSE) para mais detalhes.
