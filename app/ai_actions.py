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

from . import db
from .ai_analyst import ask_ai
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
    if any(sep in low for sep in (' e ', ' depois ', ',', ';')):
        return None

    # Auto-heal / fix errors
    if any(k in low for k in ("corrigir erro", "corrija erro", "corrigir tudo", "auto reparo", "auto-reparo", "consertar", "arrumar erro", "limpar erro", "reparar sistema", "saude do sistema")):
        return {
            "reply": "Executando auto-reparo completo dos serviços, cache DNS, NAS USB e alertas do Pi-Sentinel.",
            "avatar_pose": "analyzing",
            "actions": [{"action": "auto_heal", "params": {}}],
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
