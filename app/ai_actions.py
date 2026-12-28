"""Autonomous Safe Action Executor & Natural-Language AI Command Engine for Pi-Sentinel.

Allows the operator to request real actions in natural Portuguese (e.g.
'corrigir erros', 'bloquear ip 192.168.0.25', 'liberar 192.168.0.25',
'auditar vulnerabilidades', 'bloquear tiktok.com', 'limpar fantasmas', 'fazer backup')
or trigger 1-click Auto-Heal, strictly bounded to audited, safe system operations.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from datetime import datetime
from typing import Any

from . import db, soc_engine
from .ai_analyst import (
    analyze_siem_events_with_ai,
    analyze_soc_case_with_ai,
    analyze_soc_posture_with_ai,
    ask_ai,
)
from .auth import get_login_guard_status
from .backup_manager import create_backup
from .config import load_settings
from .device_classifier import classify_all_lan_devices
from .diagnostics import fmt_ts
from .quarantine import deep_xray_device
from .usb_manager import list_usb_mounts, rescan_usb
from .wol_watcher import send_wol_packet

RESTARTABLE_SERVICES = {"AdGuardHome", "smbd", "nmbd", "filebrowser", "fail2ban"}

IPV4_RE = re.compile(r"\b(192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z]{2,})+)\b", re.I)

ACTION_CATALOG_PROMPT = """Você é o planejador de ações do Pi-Sentinel (agente de cibersegurança residencial).
Converta o pedido do operador em um JSON puro (sem markdown, sem texto fora do JSON) seguindo EXATAMENTE este formato:
{
  "reply": "Resumo curto em português do que será executado",
  "avatar_pose": "analyzing|anomaly|speedtest|camera|success|warning",
  "actions": [
    {"action": "NOME_DA_ACAO", "params": {...}}
  ]
}

Ações permitidas (use SOMENTE estas):
- "auto_heal": {} -> Diagnostica e corrige erros automaticamente (reinicia serviços caídos, checa USB NAS, limpa cache DNS, limpa fantasmas >24h, limpa alertas resolvidos e garante portal/sinkhole ativos).
- "quarantine_ip": {"target": "IP ou MAC ou nome do aparelho", "reason": "motivo curto"} -> Coloca o dispositivo em Quarentena (UFW + Micro-DNS + Portal Cativo).
- "release_ip": {"target": "IP ou MAC ou nome ou 'todos'"} -> Libera da quarentena.
- "block_domain": {"domain": "exemplo.com"} -> Bloqueia domínio no AdGuard Home.
- "allow_domain": {"domain": "exemplo.com"} -> Libera (adiciona à Whitelist) um domínio bloqueado no AdGuard Home.
- "doh_guard": {"enabled": true} -> Ativa ou desativa a Proteção Anti-Bypass DNS (bloqueia DoH/DoT/DoQ externos como dns.google e 1.1.1.1).
- "start_focus": {"minutes": 60} -> Ativa Modo Foco (bloqueia redes sociais/distrações).
- "stop_focus": {} -> Cancela Modo Foco.
- "run_vuln_audit": {} -> Roda Auditoria de Vulnerabilidades da casa (UPnP + portas PCs/câmeras/IoT).
- "run_xray": {"target": "IP ou MAC ou nome"} -> Roda Raio-X profundo + histórico DNS do aparelho.
- "run_speedtest": {} -> Roda Speedtest Gigabit (via Watchdog PC ou fallback Pi).
- "scan_lan": {} -> Executa varredura LAN e classificação de aparelhos.
- "purge_ghosts": {"max_age_hours": 24} -> Remove dispositivos desconhecidos offline há mais de 24h.
- "restart_service": {"service": "AdGuardHome|smbd|nmbd|filebrowser|fail2ban"} -> Reinicia um serviço específico.
- "create_backup": {} -> Faz backup imediato no NAS USB.
- "send_wol": {} -> Envia Wake-on-LAN para ligar o PC padrão.
- "clear_alerts": {} -> Marca alertas antigos/lidos como reconhecidos.
- "clear_outages": {} -> Apaga todos os registros antigos de erros de queda (energia, subtensão 5V, reboot, quedas WAN/DNS, quedas de serviço e falsos alarmes de aparelho crítico offline).
- "soc_security_sweep": {} -> Playbook completo SOC: correlaciona eventos 24h em Casos MITRE ATT&CK, verifica ARP Guard (MITM), Honeypot, integridade criptográfica do Audit Log SHA-256, SIEM (Syslog/EDR) e gera análise executiva de segurança com a IA.
- "analyze_soc_case": {"case_id": 0} -> Executa triagem forense com IA de um Caso SOC específico (ou do caso aberto mais crítico se case_id=0), salva o parecer nas notas do caso e move para triagem.
- "contain_soc_case": {"case_id": 0} -> Contém um Caso SOC aberto (aplica Quarentena L2 no IP/MAC da entidade respeitando trava anti-autobloqueio, marca caso como 'contained' e registra no Audit Log SHA-256).
- "verify_audit_integrity": {} -> Verifica criptograficamente a cadeia SHA-256 do Audit Log, sessões ativas e bloqueios de força bruta.
- "analyze_siem_threats": {} -> Analisa com IA os eventos recentes do SIEM (Syslog UDP e Micro-Agente Windows EDR).
- "check_arp_and_honeypot": {} -> Verifica integridade ARP do gateway contra MITM e atividade recente nas portas-isca do Honeypot.

Se o pedido não corresponder a nenhuma ação operacional ou for só uma pergunta, retorne "actions": [] e responda em "reply".
"""


def _resolve_device_target(target: str) -> tuple[str, str, str]:
    """Resolve an IP, MAC, or device name fragment into (mac, ip, label)."""
    t = (target or "").strip()
    if not t:
        return "", "", ""
    devs = db.list_lan_devices()
    m_ip = IPV4_RE.search(t)
    m_mac = MAC_RE.search(t)
    t_low = t.lower()

    if m_mac:
        mac = m_mac.group(1).lower()
        for d in devs:
            if (d.get("mac") or "").lower() == mac:
                return mac, (d.get("ip") or ""), (d.get("notes") or d.get("hostname") or d.get("ip") or mac)
        return mac, "", mac

    if m_ip:
        ip = m_ip.group(1)
        # Prefer active ARP MAC if duplicate rows share IP
        matches = [d for d in devs if (d.get("ip") or "").strip() == ip]
        if matches:
            matches.sort(key=lambda x: int(x.get("last_seen") or 0), reverse=True)
            d = matches[0]
            return (d.get("mac") or "").lower(), ip, (d.get("notes") or d.get("hostname") or ip)
        return "", ip, ip

    # Fuzzy match by notes / hostname / vendor / model
    for d in devs:
        hay = " ".join(
            str(d.get(k) or "") for k in ("notes", "hostname", "vendor", "device_brand", "device_model")
        ).lower()
        if t_low in hay:
            return (d.get("mac") or "").lower(), (d.get("ip") or ""), (d.get("notes") or d.get("ip") or d.get("mac") or t)

    return "", "", t


def run_auto_heal(ctx: dict[str, Any]) -> dict[str, Any]:
    """Inspect core services, USB NAS, AdGuard cache, Quarantine portal, ghost devices & alerts, fixing issues safely."""
    steps: list[dict[str, Any]] = []
    fixed = 0
    warnings = 0

    # 1. Check & heal critical systemd services
    for svc in ("AdGuardHome", "filebrowser", "smbd", "nmbd", "ufw", "fail2ban", "tailscaled"):
        try:
            st = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, timeout=4)
            state = (st.stdout or "").strip()
            if state != "active":
                subprocess.run(["systemctl", "restart", svc], capture_output=True, text=True, timeout=12, check=False)
                st2 = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, timeout=4)
                now_state = (st2.stdout or "").strip()
                if now_state == "active":
                    fixed += 1
                    steps.append({"item": f"Serviço {svc}", "status": "fixed", "detail": f"Estava '{state}' e foi reiniciado com sucesso."})
                else:
                    warnings += 1
                    steps.append({"item": f"Serviço {svc}", "status": "warn", "detail": f"Permanece '{now_state}' após tentativa de reinício."})
            else:
                steps.append({"item": f"Serviço {svc}", "status": "ok", "detail": "Ativo e saudável."})
        except Exception as exc:
            warnings += 1
            steps.append({"item": f"Serviço {svc}", "status": "warn", "detail": str(exc)})

    # 2. Quarantine Portal (port 80) & DNS Sinkhole (port 5354)
    qm = ctx.get("quarantine_manager")
    if qm:
        if not qm.portal.running:
            qm.portal.start()
            fixed += 1 if qm.portal.running else 0
            steps.append({
                "item": "Portal de Quarentena (:80)",
                "status": "fixed" if qm.portal.running else "warn",
                "detail": "Reiniciado com sucesso." if qm.portal.running else f"Falha: {qm.portal.last_error}",
            })
        else:
            steps.append({"item": "Portal de Quarentena (:80)", "status": "ok", "detail": "Ativo."})
        if not qm.dns_sinkhole.running:
            qm.dns_sinkhole.start()
            fixed += 1 if qm.dns_sinkhole.running else 0
            steps.append({
                "item": "Micro-DNS Quarentena (:5354)",
                "status": "fixed" if qm.dns_sinkhole.running else "warn",
                "detail": "Reiniciado com sucesso." if qm.dns_sinkhole.running else f"Falha: {qm.dns_sinkhole.last_error}",
            })
        else:
            steps.append({"item": "Micro-DNS Quarentena (:5354)", "status": "ok", "detail": "Ativo."})

    # 3. USB NAS check & rescan if missing
    try:
        mounts = list_usb_mounts()
        if not mounts:
            rescan_usb()
            mounts2 = list_usb_mounts()
            if mounts2:
                fixed += 1
                steps.append({"item": "NAS USB", "status": "fixed", "detail": f"Unidade montada novamente ({mounts2[0].get('name')})."})
            else:
                steps.append({"item": "NAS USB", "status": "ok", "detail": "Nenhum disco USB externo desconectado encontrado."})
        else:
            steps.append({"item": "NAS USB", "status": "ok", "detail": f"{len(mounts)} unidade(s) montada(s) normalmente."})
    except Exception as exc:
        warnings += 1
        steps.append({"item": "NAS USB", "status": "warn", "detail": str(exc)})

    # 4. Refresh AdGuard DNS cache (routine maintenance, not counted as broken-fix)
    lw = ctx.get("lan_watcher")
    if lw:
        try:
            ag = lw.get_adguard_client()
            if ag.clear_cache():
                steps.append({"item": "Cache DNS (AdGuard)", "status": "ok", "detail": "Cache DNS limpo e atualizado."})
            lw.check_dns_once()
        except Exception as exc:
            warnings += 1
            steps.append({"item": "AdGuard Home", "status": "warn", "detail": f"Erro ao consultar AdGuard: {exc}"})

    # 5. Purge stale offline ghost devices (>24h)
    try:
        pg = db.purge_offline_ghost_devices(max_age_hours=24)
        cnt = int(pg.get("removed_count") or 0)
        if cnt > 0:
            fixed += 1
            steps.append({"item": "Fantasmas offline (>24h)", "status": "fixed", "detail": f"{cnt} registro(s) fantasma(s) removido(s)."})
        else:
            steps.append({"item": "Fantasmas offline (>24h)", "status": "ok", "detail": "Nenhum registro antigo pendente."})
    except Exception:
        pass

    # 6. Clear stale watch_critical + resolve service_down / non-critical alerts & timeline events
    try:
        with db.get_conn() as conn:
            c_stale = conn.execute(
                """
                UPDATE lan_devices SET watch_critical = 0
                WHERE watch_critical = 1
                  AND (
                    ip LIKE '192.168.1.%'
                    OR ip LIKE 'fe80::%'
                    OR EXISTS (SELECT 1 FROM quarantined_devices q WHERE LOWER(q.mac)=LOWER(lan_devices.mac) AND q.active=1)
                  )
                """
            ).rowcount or 0
            if c_stale:
                fixed += 1
                steps.append({"item": "Monitoramento crítico", "status": "fixed", "detail": f"{c_stale} aparelho(s) em quarentena/sub-rede antiga limpo(s)."})

            svc_cond = "category = 'SYSTEM'" if warnings == 0 else "0=1"
            cur = conn.execute(
                f"UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0 AND (severity IN ('info', 'low', 'medium') OR {svc_cond})"
            )
            acked = cur.rowcount or 0
            tl_cur = conn.execute(
                "UPDATE timeline_events SET status = 'resolved', situation = 'resolvido' "
                "WHERE (status != 'resolved' OR situation != 'resolvido') "
                "AND (severity IN ('info', 'low', 'medium', 'ok') OR (kind = 'service_down' AND ? = 0))",
                (warnings,),
            )
            tl_res = tl_cur.rowcount or 0
        if acked > 0 or tl_res > 0:
            fixed += 1
            steps.append({"item": "Alertas e eventos resolvidos", "status": "fixed", "detail": f"{acked} alerta(s) e {tl_res} evento(s) limpo(s)."})
        else:
            steps.append({"item": "Alertas e eventos", "status": "ok", "detail": "Nenhum alerta básico ou de serviço pendente."})
    except Exception:
        pass

    # 7. Refresh service monitor status
    sm = ctx.get("service_monitor")
    if sm:
        try:
            sm.check_once()
        except Exception:
            pass

    if warnings == 0 and fixed > 0:
        summary = f"Auto-reparo concluído: {fixed} correção/otimização aplicada e todos os serviços estão saudáveis!"
    elif warnings == 0:
        summary = "Verificação concluída: nenhum erro encontrado — todos os serviços estão 100% operacionais!"
    else:
        summary = f"Auto-reparo concluído com {fixed} correção(ões) e {warnings} ponto(s) de atenção."

    return {
        "ok": warnings == 0,
        "fixed_count": fixed,
        "warnings_count": warnings,
        "steps": steps,
        "summary": summary,
    }


def _fast_parse_command(text: str) -> dict[str, Any] | None:
    """Instant deterministic intent parser for direct, unambiguous Portuguese commands."""
    raw = (text or "").strip()
    low = raw.lower()
    if not low:
        return None
    if "arp" in low and "honeypot" in low:
        return {
            "reply": "Verificando integridade ARP do roteador (anti-MITM) e atividade do Honeypot LAN.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "check_arp_and_honeypot", "params": {}}],
        }
    if any(sep in low for sep in (' e ', ' depois ', ',', ';')):
        return None

    # SOC Full Security Sweep & AI Analysis
    if any(k in low for k in ("varredura soc", "analise soc", "análise soc", "analise de seguranca", "análise de segurança", "auditoria soc", "postura soc", "postura de seguranca", "postura de segurança", "checar seguranca", "checar segurança", "verificar seguranca", "verificar segurança", "analisar seguranca", "analisar segurança")):
        return {
            "reply": "Executando Playbook Completo de Segurança SOC (Correlação MITRE, ARP, Honeypot, Audit SHA-256, SIEM e análise IA).",
            "avatar_pose": "analyzing",
            "actions": [{"action": "soc_security_sweep", "params": {}}],
        }

    # Contain specific SOC case
    if any(k in low for k in ("conter caso", "isolar caso", "bloquear caso", "quarentenar caso")):
        m_id = re.search(r"#?(\d+)", low)
        cid = int(m_id.group(1)) if m_id else 0
        return {
            "reply": f"Executando contenção de segurança no Caso SOC {'#' + str(cid) if cid else 'mais crítico aberto'}.",
            "avatar_pose": "anomaly",
            "actions": [{"action": "contain_soc_case", "params": {"case_id": cid}}],
        }

    # AI Forensic Triage on SOC case(s)
    if any(k in low for k in ("analisar caso", "analise caso", "analise o caso", "triagem soc", "analisar incidente", "analisar ameaca", "analisar ameaça", "casos soc")):
        m_id = re.search(r"#?(\d+)", low)
        cid = int(m_id.group(1)) if m_id else 0
        return {
            "reply": f"Executando análise forense SOC com IA no caso {'#' + str(cid) if cid else 'mais crítico aberto'}.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "analyze_soc_case", "params": {"case_id": cid}}],
        }

    # Verify Audit Log SHA-256 Integrity
    if any(k in low for k in ("verificar auditoria", "integridade", "audit log", "cadeia sha", "sha256", "sha-256")):
        return {
            "reply": "Verificando integridade criptográfica da cadeia Audit Log SHA-256 e sessões ativas.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "verify_audit_integrity", "params": {}}],
        }

    # Analyze SIEM (Syslog + Endpoint Windows) with AI
    if any(k in low for k in ("analisar siem", "analisar syslog", "analisar logs", "ameacas siem", "ameaças siem", "eventos siem", "eventos windows", "edr")):
        return {
            "reply": "Analisando eventos SIEM (Syslog e Endpoints Windows) com IA em busca de ameaças e persistência.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "analyze_siem_threats", "params": {}}],
        }

    # Check ARP Spoofing Guard & Honeypot
    if any(k in low for k in ("arp", "mitm", "honeypot", "isca")):
        return {
            "reply": "Verificando integridade ARP do roteador (anti-MITM) e atividade do Honeypot LAN.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "check_arp_and_honeypot", "params": {}}],
        }

    # Auto-heal / fix errors
    if any(k in low for k in ("corrigir erro", "corrija erro", "corrigir tudo", "auto reparo", "auto-reparo", "consertar", "arrumar erro", "limpar erro", "reparar sistema", "saude do sistema")):
        return {
            "reply": "Executando auto-reparo completo dos serviços, cache DNS, NAS USB e alertas do Pi-Sentinel.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "auto_heal", "params": {}}],
        }

    # Clear outage / power / drop history
    if any(k in low for k in ("apagar erros de queda", "limpar erros de queda", "apagar queda", "limpar queda", "zerar queda", "limpar quedas", "apagar quedas")):
        return {
            "reply": "Apagando todos os registros antigos de erros de queda (energia, subtensão 5V, WAN, DNS e serviços).",
            "avatar_pose": "success",
            "actions": [{"action": "clear_outages", "params": {}}],
        }

    # Clear / acknowledge alerts
    if any(k in low for k in ("zerar alerta", "limpar alerta", "reconhecer alerta", "limpar aviso", "apagar alerta")):
        return {
            "reply": "Zerando todos os alertas e eventos pendentes do painel.",
            "avatar_pose": "success",
            "actions": [{"action": "clear_alerts", "params": {}}],
        }

    # Optimize DNS
    if any(k in low for k in ("otimizar dns", "acelerar dns", "melhorar dns", "dns rapido", "dns rápido")):
        return {
            "reply": "Otimizando AdGuard Home com Cloudflare Security DoT/DoH (São Paulo) e cache de 16 MB.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "optimize_dns", "params": {}}],
        }

    # Release / allow domain (Whitelist in AdGuard) — when a domain is present and not a private LAN IP
    if any(k in low for k in ("liberar site", "liberar dominio", "liberar domínio", "desbloquear site", "desbloquear dominio", "desbloquear domínio", "whitelist", "permitir site", "permitir dominio", "permitir domínio")) and not IPV4_RE.search(raw):
        m_dom = DOMAIN_RE.search(low)
        if m_dom:
            dom = m_dom.group(1).lower()
            return {
                "reply": f"Liberando o domínio {dom} na lista de exceções (Whitelist) do AdGuard Home.",
                "avatar_pose": "success",
                "actions": [{"action": "allow_domain", "params": {"domain": dom}}],
            }

    # Release / unblock IP
    if any(k in low for k in ("liberar", "desbloquear", "tirar da quarentena", "remover quarentena")):
        m_ip = IPV4_RE.search(raw)
        m_mac = MAC_RE.search(raw)
        if "todos" in low or "tudo" in low:
            return {
                "reply": "Liberando todos os dispositivos atualmente em quarentena.",
                "avatar_pose": "success",
                "actions": [{"action": "release_ip", "params": {"target": "todos"}}],
            }
        target = m_ip.group(1) if m_ip else (m_mac.group(1) if m_mac else "")
        if target:
            return {
                "reply": f"Liberando {target} da quarentena (UFW, NAT e AdGuard).",
                "avatar_pose": "success",
                "actions": [{"action": "release_ip", "params": {"target": target}}],
            }

    # Quarantine / block IP
    if any(k in low for k in ("bloquear ip", "bloqueia ip", "bloqueia o ip", "bloquear o ip", "quarentena", "derrubar", "isolar")):
        m_ip = IPV4_RE.search(raw)
        m_mac = MAC_RE.search(raw)
        target = m_ip.group(1) if m_ip else (m_mac.group(1) if m_mac else "")
        if target:
            return {
                "reply": f"Ativando Quarentena (UFW + Micro-DNS + Portal de Aviso) para {target}.",
                "avatar_pose": "anomaly",
                "actions": [{"action": "quarantine_ip", "params": {"target": target, "reason": f"Bloqueio via Ações IA: {raw[:80]}"}}],
            }

    # Block domain (only when no private LAN IP is present)
    if any(k in low for k in ("bloquear site", "bloquear dominio", "bloquear domínio", "bloqueia site", "bloqueia dominio", "bloquear ")) and not IPV4_RE.search(raw):
        m_dom = DOMAIN_RE.search(low)
        if m_dom:
            dom = m_dom.group(1).lower()
            return {
                "reply": f"Bloqueando o domínio {dom} no AdGuard Home para toda a rede.",
                "avatar_pose": "anomaly",
                "actions": [{"action": "block_domain", "params": {"domain": dom}}],
            }

    # Deep X-Ray on an IP
    if any(k in low for k in ("raio-x", "raio x", "investigar", "quem e", "quem é", "analisar ip")):
        m_ip = IPV4_RE.search(raw)
        m_mac = MAC_RE.search(raw)
        target = m_ip.group(1) if m_ip else (m_mac.group(1) if m_mac else "")
        if target:
            return {
                "reply": f"Executando Raio-X profundo e consulta DNS para {target}.",
                "avatar_pose": "analyzing",
                "actions": [{"action": "run_xray", "params": {"target": target}}],
            }

    # Vulnerability / UPnP audit
    if any(k in low for k in ("auditar", "auditoria", "vulnerabilidade", "upnp", "portas abertas")):
        return {
            "reply": "Executando Auditoria de Vulnerabilidades da casa e verificação UPnP no roteador.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "run_vuln_audit", "params": {}}],
        }

    # Speedtest
    if any(k in low for k in ("velocidade", "speedtest", "internet", "mbps")):
        return {
            "reply": "Iniciando teste de velocidade Gigabit (com fallback automático para o Pi).",
            "avatar_pose": "speedtest",
            "actions": [{"action": "run_speedtest", "params": {}}],
        }

    # Anti-Bypass DNS (DoH/DoT/DoQ) toggle
    if any(k in low for k in ("anti-bypass", "antibypass", "anti bypass", "doh", "dns privado", "outro dns")):
        disable = any(k in low for k in ("desativ", "deslig", "parar", "off", "remover", "liberar"))
        en = not disable
        return {
            "reply": (
                "Ativando Proteção Anti-Bypass DNS (bloqueio de DoH/DoT/DoQ externos) no AdGuard Home."
                if en
                else "Desativando Proteção Anti-Bypass DNS (DoH/DoT/DoQ) no AdGuard Home."
            ),
            "avatar_pose": "analyzing",
            "actions": [{"action": "doh_guard", "params": {"enabled": en}}],
        }

    # Scan LAN
    if any(k in low for k in ("escanear rede", "varredura", "escaneia", "identificar aparelho")):
        return {
            "reply": "Executando varredura completa da rede LAN e classificação de dispositivos.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "scan_lan", "params": {}}],
        }

    # Purge ghosts
    if any(k in low for k in ("fantasma", "limpar offline")):
        return {
            "reply": "Removendo dispositivos desconhecidos offline há mais de 24 horas.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "purge_ghosts", "params": {"max_age_hours": 24}}],
        }

    # Focus mode
    if "modo foco" in low or "foco" in low:
        if any(k in low for k in ("parar", "desativar", "cancelar", "desligar")):
            return {
                "reply": "Desativando Modo Foco no AdGuard Home.",
                "avatar_pose": "success",
                "actions": [{"action": "stop_focus", "params": {}}],
            }
        m_min = re.search(r"(\d+)\s*(?:min|m\b|hora|h\b)", low)
        mins = 60
        if m_min:
            val = int(m_min.group(1))
            mins = val * 60 if "hora" in m_min.group(0) or m_min.group(0).endswith("h") else val
        mins = max(5, min(720, mins))
        return {
            "reply": f"Ativando Modo Foco por {mins} minutos no AdGuard Home.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "start_focus", "params": {"minutes": mins}}],
        }

    # Backup
    if "backup" in low:
        return {
            "reply": "Criando cópia de segurança completa agora.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "create_backup", "params": {}}],
        }

    # Wake-on-LAN
    if any(k in low for k in ("ligar pc", "liga o pc", "wake on lan", "wol", "acordar pc")):
        return {
            "reply": "Enviando pacote mágico Wake-on-LAN para o PC configurado.",
            "avatar_pose": "success",
            "actions": [{"action": "send_wol", "params": {}}],
        }

    # Restart specific whitelisted service
    if "reiniciar" in low or "restart" in low:
        for svc_key, svc_name in (
            ("adguard", "AdGuardHome"),
            ("dns", "AdGuardHome"),
            ("samba", "smbd"),
            ("smb", "smbd"),
            ("filebrowser", "filebrowser"),
            ("fail2ban", "fail2ban"),
        ):
            if svc_key in low:
                return {
                    "reply": f"Reiniciando o serviço {svc_name} no Raspberry Pi.",
                    "avatar_pose": "analyzing",
                    "actions": [{"action": "restart_service", "params": {"service": svc_name}}],
                }

    return None


def _plan_with_ai(command: str) -> dict[str, Any]:
    """Use Gemini (or configured LLM) to translate complex Portuguese commands into safe structured actions."""
    devs = db.list_lan_devices()
    q_devs = db.list_quarantined_devices(active_only=True)
    ctx_obj = {
        "dispositivos_lan": [
            {
                "ip": d.get("ip"),
                "mac": d.get("mac"),
                "nome": d.get("notes") or d.get("hostname") or d.get("vendor") or d.get("ip"),
                "confianca": "confiavel" if int(d.get("trusted") or 0) == 1 else ("suspeito" if int(d.get("trusted") or 0) == -1 else "desconhecido"),
            }
            for d in devs[:30]
        ],
        "em_quarentena": [{"ip": q.get("ip"), "mac": q.get("mac")} for q in q_devs],
        "casos_soc_abertos": [
            {
                "id": c.get("id"),
                "titulo": c.get("title"),
                "entidade": c.get("entity_id"),
                "risco": c.get("risk_score"),
                "status": c.get("status"),
                "mitre": [t.get("id") for t in (c.get("mitre_techniques") or [])],
            }
            for c in db.list_soc_cases(status="open", limit=10)
        ],
    }
    res = ask_ai(
        f"{ACTION_CATALOG_PROMPT}\n\nPedido do operador: {command}",
        context=json.dumps(ctx_obj, ensure_ascii=False),
    )
    if not res.get("ok"):
        return {
            "reply": res.get("text") or "Não foi possível consultar a IA para interpretar este comando.",
            "avatar_pose": "warning",
            "actions": [],
            "ai_used": False,
        }
    raw_txt = (res.get("text") or "").strip()
    m = re.search(r"\{.*\}", raw_txt, re.S)
    if not m:
        return {
            "reply": raw_txt[:400],
            "avatar_pose": "idle",
            "actions": [],
            "ai_used": True,
        }
    try:
        parsed = json.loads(m.group(0))
        return {
            "reply": str(parsed.get("reply") or "Plano gerado pela IA."),
            "avatar_pose": str(parsed.get("avatar_pose") or "analyzing"),
            "actions": list(parsed.get("actions") or [])[:5],
            "ai_used": True,
        }
    except Exception:
        return {
            "reply": raw_txt[:400],
            "avatar_pose": "idle",
            "actions": [],
            "ai_used": True,
        }


def execute_ai_command(command: str, ctx: dict[str, Any], requester_ip: str = "") -> dict[str, Any]:
    """Parse (fast intent or Gemini) and execute safe, real Pi-Sentinel actions."""
    t0 = time.monotonic()
    cmd = (command or "").strip()
    if not cmd:
        return {"ok": False, "error": "Informe um comando para o agente executar."}

    plan = _fast_parse_command(cmd)
    used_ai = False
    if plan is None:
        plan = _plan_with_ai(cmd)
        used_ai = bool(plan.get("ai_used"))

    actions = plan.get("actions") or []
    results: list[dict[str, Any]] = []
    final_pose = plan.get("avatar_pose") or "success"
    any_fail = False

    qm = ctx["quarantine_manager"]
    lw = ctx["lan_watcher"]
    va = ctx["vuln_auditor"]
    iq = ctx["internet_quality"]
    fm = ctx["focus_manager"]

    for step in actions:
        act = str(step.get("action") or "").strip()
        params = step.get("params") or {}
        item_res: dict[str, Any] = {"action": act, "ok": False, "summary": ""}

        try:
            if act == "auto_heal":
                ah = ctx.get("auto_healer")
                r = ah.run_repair(source="ai_action", include_vuln_audit=False) if ah else run_auto_heal(ctx)
                item_res = {"action": act, "ok": r["ok"], "summary": r["summary"], "data": r}
                final_pose = "success" if r["ok"] else "warning"

            elif act == "quarantine_ip":
                target = str(params.get("target") or "")
                mac, ip, label = _resolve_device_target(target)
                if not ip:
                    item_res = {"action": act, "ok": False, "summary": f"Não encontrei nenhum dispositivo com '{target}' na LAN."}
                else:
                    r = qm.quarantine_device(
                        mac=mac,
                        ip=ip,
                        reason=str(params.get("reason") or f"Bloqueado via Ações IA ({cmd[:60]})"),
                        source="manual",
                        requester_ip=requester_ip,
                    )
                    if r.get("ok"):
                        item_res = {
                            "action": act,
                            "ok": True,
                            "summary": f"🔒 {label} ({ip}) colocado em Quarentena! Acesso ao Pi bloqueado e tela de aviso ativa.",
                            "data": {"ip": ip, "mac": mac},
                        }
                        final_pose = "anomaly"
                    else:
                        item_res = {"action": act, "ok": False, "summary": r.get("error", "Falha ao bloquear IP.")}

            elif act == "release_ip":
                target = str(params.get("target") or "")
                if target.lower() in ("todos", "all", "tudo"):
                    active_q = db.list_quarantined_devices(active_only=True)
                    for qd in active_q:
                        qm.release_device(mac=qd.get("mac", ""), ip=qd.get("ip", ""))
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": f"✅ {len(active_q)} dispositivo(s) liberado(s) da quarentena.",
                    }
                    final_pose = "success"
                else:
                    mac, ip, label = _resolve_device_target(target)
                    r = qm.release_device(mac=mac, ip=ip or target)
                    item_res = {
                        "action": act,
                        "ok": bool(r.get("ok")),
                        "summary": f"✅ {label or target} liberado da quarentena (UFW, NAT e AdGuard limpos).",
                        "data": {"ip": r.get("ip"), "mac": r.get("mac")},
                    }
                    final_pose = "success"

            elif act == "block_domain":
                dom = str(params.get("domain") or "").strip().lower()
                r = lw.get_adguard_client().block_domain(dom)
                item_res = {"action": act, "ok": True, "summary": f"🌐 Domínio {dom} bloqueado no AdGuard Home.", "data": r}
                final_pose = "success"

            elif act == "allow_domain":
                dom = str(params.get("domain") or "").strip().lower()
                r = lw.get_adguard_client().allow_domain(dom)
                item_res = {"action": act, "ok": True, "summary": f"✅ Domínio {dom} liberado na Whitelist do AdGuard Home (sem bloquear mais).", "data": r}
                final_pose = "success"

            elif act == "doh_guard":
                en = bool(params.get("enabled", True))
                r = lw.get_adguard_client().set_doh_bypass(en)
                if r.get("ok", r.get("online", True)) and not r.get("error"):
                    lbl = "ATIVADA" if bool(r.get("enabled", en)) else "DESATIVADA"
                    rules_n = r.get("rules_count", 0)
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": f"🔒 Proteção Anti-Bypass DNS (DoH/DoT/DoQ) {lbl}" + (f" ({rules_n} regras ativas)." if r.get("enabled", en) else "."),
                        "data": r,
                    }
                    final_pose = "success"
                else:
                    item_res = {"action": act, "ok": False, "summary": r.get("error", "Falha ao alterar Anti-Bypass DNS.")}

            elif act == "start_focus":
                mins = int(params.get("minutes") or 60)
                r = fm.start_focus(minutes=mins, label="Modo Foco (Ações IA)")
                item_res = {"action": act, "ok": True, "summary": f"🎯 Modo Foco ativado por {mins} minutos.", "data": r}
                final_pose = "success"

            elif act == "stop_focus":
                r = fm.cancel_all()
                item_res = {"action": act, "ok": True, "summary": "✅ Modo Foco desativado.", "data": r}
                final_pose = "success"

            elif act == "run_vuln_audit":
                r = va.run_audit(trigger="ai_action")
                if r.get("ok"):
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": f"🔍 Auditoria concluída: Score {r['house_score']}/100 ({r['counts']['scanned']} hosts) • UPnP: {r['upnp']['summary']}",
                        "data": {"house_score": r["house_score"], "overall_risk": r["overall_risk"], "upnp_risk": r["upnp"]["risk"]},
                    }
                    final_pose = "anomaly" if r["overall_risk"] == "critico" else "success"
                else:
                    item_res = {"action": act, "ok": False, "summary": r.get("error", "Falha na auditoria.")}

            elif act == "run_xray":
                target = str(params.get("target") or "")
                mac, ip, label = _resolve_device_target(target)
                if not ip:
                    item_res = {"action": act, "ok": False, "summary": f"IP/dispositivo '{target}' não encontrado."}
                else:
                    ag_cli = lw.get_adguard_client() if lw.adguard_online else None
                    r = deep_xray_device(ip, mac, adguard_client=ag_cli)
                    if r.get("ok"):
                        clues = " ".join(r.get("clues") or [])
                        item_res = {
                            "action": act,
                            "ok": True,
                            "summary": f"🔎 Raio-X {label} ({ip}): {'Online' if r['reachable'] else 'Offline'} • {r['os_guess']} • {clues}",
                            "data": r,
                        }
                        final_pose = "success"
                    else:
                        item_res = {"action": act, "ok": False, "summary": r.get("error", "Falha no Raio-X.")}

            elif act == "run_speedtest":
                r = iq.run_speedtest(trigger="ai_action")
                if r.get("ok"):
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": f"⚡ Velocidade medida: ↓ {r.get('download_mbps')} Mbps | ↑ {r.get('upload_mbps')} Mbps | Ping {r.get('ping_ms')} ms ({r.get('source_label') or r.get('source')}).",
                        "data": r,
                    }
                    final_pose = "success"
                else:
                    item_res = {"action": act, "ok": False, "summary": r.get("error", "Falha no Speedtest.")}

            elif act == "scan_lan":
                devs = lw.scan_lan_once(deep=True)
                ag_cli = lw.get_adguard_client() if lw.adguard_online else None
                try:
                    classify_all_lan_devices(adguard_client=ag_cli)
                except Exception:
                    pass
                online_n = len(lw.live_online_macs)
                item_res = {"action": act, "ok": True, "summary": f"📡 Varredura ativa concluída: {online_n} online agora ({len(devs)} no total)."}
                final_pose = "success"

            elif act == "purge_ghosts":
                hrs = int(params.get("max_age_hours") or 24)
                r = db.purge_offline_ghost_devices(max_age_hours=hrs)
                item_res = {
                    "action": act,
                    "ok": True,
                    "summary": f"🧹 {r.get('removed_count', 0)} dispositivo(s) fantasma(s) offline (>{hrs}h) removido(s).",
                    "data": r,
                }
                final_pose = "success"

            elif act == "restart_service":
                svc = str(params.get("service") or "").strip()
                if svc not in RESTARTABLE_SERVICES:
                    item_res = {"action": act, "ok": False, "summary": f"Serviço '{svc}' não está na lista segura de reinício."}
                else:
                    subprocess.run(["systemctl", "restart", svc], capture_output=True, text=True, timeout=15, check=False)
                    st = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, timeout=4).stdout.strip()
                    ok_s = st == "active"
                    item_res = {"action": act, "ok": ok_s, "summary": f"🔄 Serviço {svc}: {'reiniciado e ativo' if ok_s else f'estado {st}'}."}
                    final_pose = "success" if ok_s else "warning"

            elif act == "create_backup":
                bak = create_backup()
                item_res = {
                    "action": act,
                    "ok": bool(bak.get("ok", True)),
                    "summary": f"💾 Backup criado: {bak.get('filename')} ({bak.get('size_kb')} KB) em {bak.get('location')}.",
                    "data": bak,
                }
                final_pose = "success"

            elif act == "send_wol":
                s = load_settings()
                mac_w = (s.get("wol_default_mac") or "").strip()
                name_w = (s.get("wol_default_name") or "PC").strip()
                if not mac_w:
                    item_res = {"action": act, "ok": False, "summary": "MAC padrão para Wake-on-LAN não configurado."}
                else:
                    r = send_wol_packet(mac_w)
                    item_res = {"action": act, "ok": bool(r.get("ok")), "summary": f"💻 Pacote Wake-on-LAN enviado para {name_w} ({mac_w})."}
                    final_pose = "success"

            elif act == "optimize_dns":
                from .remediation_guide import optimize_adguard_dns_fast
                opt = optimize_adguard_dns_fast()
                item_res = {"action": act, "ok": bool(opt.get("ok", True)), "summary": f"⚡ {opt.get('summary', 'DNS otimizado.')}", "data": opt}
                final_pose = "success"

            elif act == "clear_alerts":
                with db.get_conn() as conn:
                    cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
                    n = cur.rowcount or 0
                    cur_tl = conn.execute(
                        "UPDATE timeline_events SET status = 'resolved', situation = 'resolvido' "
                        "WHERE status != 'resolved' OR situation != 'resolvido'"
                    )
                    n_tl = cur_tl.rowcount or 0
                item_res = {"action": act, "ok": True, "summary": f"🧹 {n} alerta(s) e {n_tl} evento(s) zerado(s) com sucesso."}
                final_pose = "success"

            elif act == "clear_outages":
                res = db.clear_outage_errors()
                hg = ctx.get("health_guard")
                if hg:
                    try:
                        hg.sample_pi_health_now()
                    except Exception:
                        pass
                db.add_audit_log(
                    "system.clear_outages",
                    actor="ai_soc",
                    role="admin",
                    ip=requester_ip,
                    target="outage_history",
                    status="ok",
                    details=res,
                )
                item_res = {
                    "action": act,
                    "ok": True,
                    "summary": (
                        f"🧹 Erros de queda apagados: {res['alerts_deleted']} alerta(s), "
                        f"{res['timeline_deleted']} evento(s) na timeline, {res['wan_outages_deleted']} falha(s) WAN/DNS, "
                        f"{res['power_samples_deleted']} amostra(s) de subtensão e "
                        f"{res['false_critical_watch_cleared']} vigia(s) fantasma limpa(s)."
                    ),
                    "data": res,
                }
                final_pose = "success"

            elif act == "soc_security_sweep":
                corr = soc_engine.correlate_recent_timeline(hours=24)
                metrics = soc_engine.compute_soc_metrics()
                chain = db.verify_audit_chain()
                ag_st = ctx.get("arp_guard").check_once() if ctx.get("arp_guard") else {}
                hp_st = ctx.get("honeypot").status() if ctx.get("honeypot") else {}
                sl_st = ctx.get("syslog_receiver").status() if ctx.get("syslog_receiver") else {}
                open_cases = db.list_soc_cases(status="open", limit=8)
                recent_siem = db.list_siem_events(limit=15)
                sweep_payload = {
                    "kpis_soc": metrics,
                    "casos_abertos": open_cases,
                    "arp_guard": ag_st,
                    "honeypot": hp_st,
                    "syslog": sl_st,
                    "cadeia_audit_sha256": chain,
                    "login_guard": get_login_guard_status(),
                    "eventos_siem_recentes": recent_siem,
                }
                ai_res = analyze_soc_posture_with_ai(sweep_payload)
                ai_txt = ai_res.get("text") or ""
                chain_ok = bool(chain.get("ok"))
                arp_ok = bool(ag_st.get("gateway_ok", True))
                has_crit = int(metrics.get("critical_open") or 0) > 0 or not chain_ok or not arp_ok
                summary = (
                    f"🛡️ Varredura SOC concluída: {metrics.get('open_cases', 0)} caso(s) aberto(s) "
                    f"({metrics.get('critical_open', 0)} crítico(s)) • Audit SHA-256: {'Íntegra' if chain_ok else 'VIOLADA'} • "
                    f"ARP: {'Íntegro' if arp_ok else 'ALERTA MITM'} • Honeypot 24h: {hp_st.get('hits_24h', 0)} hit(s) • "
                    f"SIEM 24h: {metrics.get('siem_events_24h', 0)} evento(s)."
                )
                db.add_audit_log(
                    "ai.soc_security_sweep",
                    actor="ai_soc",
                    role="analyst",
                    ip=requester_ip,
                    target="soc_posture",
                    status="ok" if not has_crit else "warn",
                    details={"open_cases": metrics.get("open_cases", 0), "audit_ok": chain_ok, "arp_ok": arp_ok},
                )
                item_res = {
                    "action": act,
                    "ok": chain_ok and arp_ok,
                    "summary": summary,
                    "ai_analysis": ai_txt,
                    "ai_model": ai_res.get("model") or ai_res.get("provider") or "",
                    "data": {"metrics": metrics, "audit_chain": chain, "arp_ok": arp_ok, "correlated": corr.get("processed", 0)},
                }
                final_pose = "anomaly" if has_crit else "success"

            elif act == "analyze_soc_case":
                cid = int(params.get("case_id") or 0)
                if cid <= 0:
                    open_list = db.list_soc_cases(status="open", limit=1)
                    if not open_list:
                        soc_engine.correlate_recent_timeline(hours=24)
                        open_list = db.list_soc_cases(status="open", limit=1)
                    cid = int(open_list[0]["id"]) if open_list else 0
                if cid <= 0:
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": "✅ Nenhum caso SOC aberto no momento para analisar — a rede está limpa!",
                    }
                    final_pose = "success"
                else:
                    case = db.get_soc_case(cid)
                    if not case:
                        item_res = {"action": act, "ok": False, "summary": f"Caso SOC #{cid} não encontrado."}
                    else:
                        ai_res = analyze_soc_case_with_ai(case)
                        ai_txt = ai_res.get("text") or "Sem resposta da IA."
                        if ai_res.get("ok"):
                            new_st = "triaging" if case.get("status") == "new" else None
                            prev_notes = (case.get("notes") or "").strip()
                            stamp = fmt_ts(int(time.time()))
                            note_block = f"[Análise IA {stamp}]\n{ai_txt[:1500]}"
                            merged_notes = f"{note_block}\n\n{prev_notes}"[:1950] if prev_notes else note_block
                            db.update_soc_case_status(cid, status=new_st, notes=merged_notes)
                        techs = ", ".join(t.get("id", "") for t in (case.get("mitre_techniques") or []))
                        item_res = {
                            "action": act,
                            "ok": bool(ai_res.get("ok")),
                            "summary": f"🧠 Análise forense IA concluída para Caso #{cid} ({case.get('entity_id')} • Risco {case.get('risk_score')}/100 • MITRE: {techs or '--'}).",
                            "ai_analysis": ai_txt,
                            "ai_model": ai_res.get("model") or ai_res.get("provider") or "",
                            "data": {"case_id": cid, "entity_id": case.get("entity_id"), "risk_score": case.get("risk_score")},
                        }
                        final_pose = "anomaly" if int(case.get("risk_score") or 0) >= 75 else "success"

            elif act == "contain_soc_case":
                cid = int(params.get("case_id") or 0)
                if cid <= 0:
                    open_list = db.list_soc_cases(status="open", limit=1)
                    cid = int(open_list[0]["id"]) if open_list else 0
                case = db.get_soc_case(cid) if cid > 0 else None
                if not case:
                    item_res = {"action": act, "ok": False, "summary": "Nenhum caso SOC aberto encontrado para contenção."}
                else:
                    ent = str(case.get("entity_id") or "").strip()
                    mac, ip, label = _resolve_device_target(ent)
                    q_note = ""
                    if ip:
                        qr = qm.quarantine_device(
                            mac=mac,
                            ip=ip,
                            reason=f"Contenção SOC IA — Caso #{cid}: {case.get('title', '')[:80]}",
                            source="ai_soc_contain",
                            requester_ip=requester_ip,
                        )
                        if not qr.get("ok"):
                            item_res = {
                                "action": act,
                                "ok": False,
                                "summary": f"Contenção bloqueada pela trava de segurança para {ent}: {qr.get('error', 'IP protegido')}",
                            }
                            final_pose = "warning"
                            if not item_res["ok"]:
                                any_fail = True
                            results.append(item_res)
                            continue
                        q_note = f"Quarentena L2 aplicada em {label} ({ip})."
                    else:
                        q_note = f"Caso marcado como contido (entidade '{ent}' sem IP LAN quarentenável)."
                    db.update_soc_case_status(
                        cid,
                        status="contained",
                        assignee="ai_soc",
                        notes=f"[Contenção IA {fmt_ts(int(time.time()))}] {q_note}\n" + (case.get("notes") or ""),
                    )
                    db.add_audit_log(
                        "ai.soc_case_contain",
                        actor="ai_soc",
                        role="analyst",
                        ip=requester_ip,
                        target=f"case:{cid}:{ent}",
                        status="ok",
                        details={"quarantined_ip": ip, "quarantined_mac": mac},
                    )
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": f"🔒 Caso SOC #{cid} CONTIDO com segurança! {q_note}",
                        "data": {"case_id": cid, "ip": ip, "mac": mac},
                    }
                    final_pose = "anomaly"

            elif act == "verify_audit_integrity":
                chain = db.verify_audit_chain()
                sessions = db.list_active_sessions()
                lg = get_login_guard_status()
                ok_c = bool(chain.get("ok"))
                item_res = {
                    "action": act,
                    "ok": ok_c,
                    "summary": (
                        f"🔐 Cadeia Audit Log SHA-256 {'ÍNTEGRA' if ok_c else 'VIOLADA'} ({chain.get('total', 0)} registros verificados) • "
                        f"{len(sessions)} sessão(ões) ativa(s) • {lg.get('locked_count', 0)} IP(s) bloqueado(s) por força bruta."
                    ),
                    "data": {"chain": chain, "active_sessions": len(sessions), "login_guard": lg},
                }
                final_pose = "success" if ok_c else "anomaly"

            elif act == "analyze_siem_threats":
                evts = db.list_siem_events(limit=35)
                if not evts:
                    item_res = {
                        "action": act,
                        "ok": True,
                        "summary": "📡 Nenhum evento SIEM (Syslog ou Endpoint Windows) registrado ainda para analisar.",
                    }
                    final_pose = "success"
                else:
                    ai_res = analyze_siem_events_with_ai(evts)
                    hi = sum(1 for e in evts if e.get("severity") in ("critical", "high"))
                    item_res = {
                        "action": act,
                        "ok": bool(ai_res.get("ok")),
                        "summary": f"📡 Análise SIEM concluída ({len(evts)} eventos recentes, {hi} alto/crítico).",
                        "ai_analysis": ai_res.get("text") or "",
                        "ai_model": ai_res.get("model") or ai_res.get("provider") or "",
                        "data": {"total_analyzed": len(evts), "high_or_critical": hi},
                    }
                    final_pose = "anomaly" if hi > 0 else "success"

            elif act == "check_arp_and_honeypot":
                ag = ctx.get("arp_guard")
                hp = ctx.get("honeypot")
                ag_st = ag.check_once() if ag else {"gateway_ok": True, "status_label": "N/D"}
                hp_st = hp.status() if hp else {"enabled": False, "hits_24h": 0, "active_ports": []}
                ok_all = bool(ag_st.get("gateway_ok", True)) and int(hp_st.get("hits_24h") or 0) == 0
                item_res = {
                    "action": act,
                    "ok": bool(ag_st.get("gateway_ok", True)),
                    "summary": (
                        f"🎯 ARP Guard: {ag_st.get('status_label', 'OK')} (GW {ag_st.get('gateway_ip', '--')} • MAC {ag_st.get('current_gateway_mac', '--')}) • "
                        f"Honeypot ({', '.join(str(p) for p in hp_st.get('active_ports', []))}): {hp_st.get('hits_24h', 0)} ataque(s) nas últimas 24h."
                    ),
                    "data": {"arp_guard": ag_st, "honeypot": hp_st},
                }
                final_pose = "success" if ok_all else "anomaly"

            else:
                item_res = {"action": act, "ok": False, "summary": f"Ação desconhecida ou não permitida: {act}"}

        except Exception as exc:
            item_res = {"action": act, "ok": False, "summary": f"Erro ao executar {act}: {exc}"}

        if not item_res["ok"]:
            any_fail = True
        results.append(item_res)

    if any_fail and final_pose == "success":
        final_pose = "warning"

    # Build concise spoken summary for Avatar voice
    if results:
        spoken = " ".join(r["summary"] for r in results[:2])
    else:
        spoken = plan.get("reply") or "Nenhuma ação executada."

    # Audit trail in action_history
    try:
        db.add_action_history(
            action_name="ai_actions",
            status="ok" if not any_fail else "partial",
            before_test={"command": cmd[:120], "ai_used": used_ai},
            after_test={"actions_count": len(results), "ok": not any_fail},
            summary=spoken[:300],
        )
    except Exception:
        pass

    return {
        "ok": not any_fail,
        "command": cmd,
        "ai_used": used_ai,
        "reply": plan.get("reply") or spoken,
        "spoken_summary": spoken,
        "avatar_pose": final_pose,
        "results": results,
        "duration_ms": round((time.monotonic() - t0) * 1000),
        "ts": fmt_ts(int(time.time())),
    }
