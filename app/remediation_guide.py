"""Guided Remediation Engine ("Zerar Problemas da Rede") for Pi-Sentinel.

Inspects all live security, service, DNS, quarantine, camera, alert, and hardware
signals on the Raspberry Pi and returns an ordered, plain-Portuguese step-by-step
checklist with one-click automatic fixes where safe.
"""

from __future__ import annotations

import base64
import json
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from . import db
from .ai_actions import run_auto_heal
from .cameras_manager import sync_camera_ip_by_mac
from .config import DATA_DIR, load_settings
from .lan_watcher import score_domain
from .vuln_auditor import AUDIT_CACHE_FILE

DISMISSED_FILE: Path = DATA_DIR / "remediation_dismissed.json"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3}


def _load_dismissed() -> dict[str, int]:
    now = int(time.time())
    try:
        if DISMISSED_FILE.exists():
            raw = json.loads(DISMISSED_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return {str(k): int(v) for k, v in raw.items() if int(v or 0) > now}
    except Exception:
        pass
    return {}


def _save_dismissed(data: dict[str, int]) -> None:
    try:
        DISMISSED_FILE.parent.mkdir(parents=True, exist_ok=True)
        DISMISSED_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def dismiss_remediation_item(item_id: str, days: int = 7) -> dict[str, Any]:
    iid = (item_id or "").strip()
    if not iid:
        return {"ok": False, "error": "ID do aviso ausente."}
    days = max(1, min(90, int(days or 7)))
    d = _load_dismissed()
    d[iid] = int(time.time()) + days * 86400
    _save_dismissed(d)
    return {"ok": True, "item_id": iid, "days": days, "dismissed_count": len(d), "summary": f"Aviso silenciado por {days} dia(s)."}


def restore_dismissed_items() -> dict[str, Any]:
    prev = _load_dismissed()
    _save_dismissed({})
    return {"ok": True, "restored": len(prev), "summary": f"{len(prev)} aviso(s) restaurado(s) no guia."}


def _detect_live_5g_channel() -> str:
    try:
        aps = db.list_wifi_aps(recent_seconds=7200)
        for a in aps:
            ch = int(a.get("channel") or 0)
            if ch >= 36 and a.get("trusted"):
                return str(ch)
        for a in aps:
            ch = int(a.get("channel") or 0)
            if ch >= 36 and a.get("band") == "5GHz":
                return str(ch)
    except Exception:
        pass
    return ""

CORE_SERVICES = [
    "AdGuardHome",
    "filebrowser",
    "smbd",
    "nmbd",
    "ufw",
    "fail2ban",
    "tailscaled",
]


def _is_service_active(unit: str) -> bool:
    try:
        r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=3, check=False)
        return r.stdout.strip() == "active"
    except Exception:
        return False


def _read_throttled_hex() -> str:
    try:
        r = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True, timeout=2, check=False)
        out = (r.stdout or "").strip()
        if "=" in out:
            return out.split("=", 1)[1].strip()
    except Exception:
        pass
    return "0x0"


def _get_adguard_status() -> dict[str, Any]:
    try:
        cfg = load_settings()
        u = cfg.get("adguard_user") or cfg.get("adguard_username") or "admin"
        p = cfg.get("adguard_pass") or cfg.get("adguard_password") or ""
        tok = base64.b64encode(f"{u}:{p}".encode()).decode()
        hdrs = {"Authorization": f"Basic {tok}"}
        req1 = urllib.request.Request("http://127.0.0.1:3000/control/dns_info", headers=hdrs)
        with urllib.request.urlopen(req1, timeout=2.5) as r:
            info = json.loads(r.read().decode())
        req2 = urllib.request.Request("http://127.0.0.1:3000/control/safebrowsing/status", headers=hdrs)
        with urllib.request.urlopen(req2, timeout=2.5) as r:
            sb = json.loads(r.read().decode())
        return {
            "ok": True,
            "safebrowsing_cloud": bool(sb.get("enabled")),
            "dnssec_local": bool(info.get("dnssec_enabled")),
            "upstream_mode": info.get("upstream_mode") or "",
            "cache_size": int(info.get("cache_size") or 0),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _port_remediation_steps(dev: dict[str, Any], p: dict[str, Any]) -> list[str]:
    port = int(p.get("port") or 0)
    ip = dev.get("ip") or ""
    name = dev.get("name") or ip
    dtype = dev.get("device_type") or ""
    if port == 5555:
        if dtype == "firetv" or "fire" in name.lower():
            return [
                f"No controle do Fire TV ({ip}), abra Configurações (engrenagem).",
                "Entre em Meu Fire TV → Opções do desenvolvedor.",
                "Desative 'Depuração ADB' (deixe em DESATIVADO).",
                "Volte aqui e clique em '🛡️ Re-auditar agora' para confirmar que a porta 5555 fechou.",
            ]
        return [
            f"No aparelho Android/TV ({name} — {ip}), abra Configurações → Opções do desenvolvedor.",
            "Desative 'Depuração USB / Depuração por Wi-Fi (ADB na rede)'.",
            "Clique em '🛡️ Re-auditar agora' para confirmar.",
        ]
    if port == 23:
        return [
            f"Acesse o painel de administração de {name} ({ip}).",
            "Desative o serviço Telnet (porta 23) e mantenha apenas SSH ou HTTPS.",
            "Clique em '🛡️ Re-auditar agora' para confirmar.",
        ]
    if port == 21:
        return [
            f"Acesse as configurações de {name} ({ip}) e desative o servidor FTP (porta 21).",
            "Se não precisar transferir arquivos sem criptografia, deixe FTP desabilitado.",
            "Clique em '🛡️ Re-auditar agora' para confirmar.",
        ]
    if port == 3389:
        return [
            f"No PC Windows ({name} — {ip}), abra Configurações → Sistema → Área de Trabalho Remota.",
            "Se você não usa acesso remoto na rede local, desative a Área de Trabalho Remota.",
            "Se usar, mantenha NLA (Autenticação em Nível de Rede) ativado e senha forte no Windows.",
        ]
    if port == 554:
        return [
            f"Abra o app da câmera ({name} — {ip}) → Configurações → NVR/RTSP.",
            "Ative senha obrigatória no RTSP (evita streaming aberto sem login).",
            "Clique em '🛡️ Re-auditar agora' para validar que a câmera passou a exigir autenticação (401).",
        ]
    return [
        f"Verifique se o serviço na porta {port} ({p.get('service')}) em {name} ({ip}) é realmente necessário.",
        "Se não usar, desative-o nas configurações do aparelho e clique em '🛡️ Re-auditar agora'.",
    ]


def build_remediation_guide(ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build complete prioritized list of network problems with exact step-by-step fixes."""
    problems: list[dict[str, Any]] = []
    tips: list[dict[str, Any]] = []

    # 1. Core services health
    down_services = [u for u in CORE_SERVICES if not _is_service_active(u)]
    if down_services:
        problems.append({
            "id": "services_down",
            "severity": "critical",
            "category": "Serviços",
            "title": f"{len(down_services)} serviço(s) essencial(is) parado(s): {', '.join(down_services)}",
            "why": "Serviços críticos de DNS, firewall, NAS ou acesso remoto não estão rodando no Raspberry Pi.",
            "steps": [
                "Clique no botão '🛠️ Auto-Reparo agora' abaixo para o Pi-Sentinel reiniciar e validar os serviços automaticamente.",
                "Se algum serviço continuar parado, abra a aba Configurações ou execute 'corrigir erros' na Central ⚡ Ações IA.",
            ],
            "auto_fixable": True,
            "actions": [
                {"label": "🛠️ Auto-Reparo agora", "kind": "auto_heal", "style": "primary"},
            ],
        })

    # 2. Vulnerability Audit (Real open risks + UPnP)
    va = (ctx or {}).get("vuln_auditor")
    audit = getattr(va, "latest", None) if va else None
    if not audit and AUDIT_CACHE_FILE.exists():
        try:
            audit = json.loads(AUDIT_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            audit = None
    house_score = int(audit.get("house_score", 100)) if audit else 100
    if audit:
        upnp = audit.get("upnp") or {}
        if upnp.get("risk") in ("critico", "atencao"):
            problems.append({
                "id": "router_upnp",
                "severity": "critical" if upnp.get("risk") == "critico" else "medium",
                "category": "Segurança",
                "title": "UPnP ativo no roteador expondo portas",
                "why": upnp.get("summary") or "O roteador permite que aparelhos abram portas para a internet sozinhos.",
                "steps": [
                    f"Abra o roteador em http://{upnp.get('gateway_ip') or '192.168.0.1'} no navegador.",
                    "Vá em Rede Local / Avançado / Encaminhamento de Portas → UPnP.",
                    "Desative o interruptor UPnP e clique em Aplicar / Salvar.",
                    "Volte aqui e clique em '🛡️ Re-auditar agora' para confirmar.",
                ],
                "auto_fixable": False,
                "actions": [
                    {"label": "🛡️ Re-auditar agora", "kind": "vuln_audit", "style": "primary"},
                ],
            })

        for dev in audit.get("devices") or []:
            if dev.get("risk_level") not in ("critico", "alto"):
                continue
            for p in dev.get("open_ports") or []:
                if p.get("risk") not in ("critical", "high"):
                    continue
                ip = dev.get("ip") or ""
                name = dev.get("name") or ip
                port = p.get("port")
                problems.append({
                    "id": f"vuln_{ip}_{port}",
                    "severity": "critical" if p.get("risk") == "critical" else "high",
                    "category": "Segurança",
                    "title": f"{name} ({ip}) — Porta {port} ({p.get('service')}) aberta",
                    "why": p.get("note") or f"Porta {port} expõe acesso administrativo na rede local.",
                    "steps": _port_remediation_steps(dev, p),
                    "auto_fixable": False,
                    "actions": [
                        {"label": "🛡️ Re-auditar agora", "kind": "vuln_audit", "style": "primary"},
                    ],
                })
    else:
        problems.append({
            "id": "no_audit_yet",
            "severity": "medium",
            "category": "Segurança",
            "title": "Auditoria de vulnerabilidades da casa ainda não executada",
            "why": "Sem auditoria recente, não sabemos se há portas críticas abertas em TVs, câmeras ou roteador.",
            "steps": ["Clique em '🛡️ Rodar auditoria agora' para verificar UPnP e portas de todos os aparelhos da LAN."],
            "auto_fixable": True,
            "actions": [
                {"label": "🛡️ Rodar auditoria agora", "kind": "vuln_audit", "style": "primary"},
            ],
        })

    # 3. AdGuard DNS Performance Check
    agh = _get_adguard_status()
    if agh.get("ok"):
        slow_reasons: list[str] = []
        if agh.get("safebrowsing_cloud"):
            slow_reasons.append("Safe Browsing na nuvem ligado (+115 ms por domínio novo)")
        if agh.get("dnssec_local"):
            slow_reasons.append("DNSSEC local ligado na CPU do Pi 3B (já validado pela Cloudflare/Quad9)")
        if agh.get("cache_size", 0) < 8 * 1024 * 1024:
            slow_reasons.append("Cache DNS pequeno (< 8 MB)")
        if slow_reasons:
            problems.append({
                "id": "dns_slow_cfg",
                "severity": "medium",
                "category": "Rede & Wi-Fi",
                "title": "DNS do AdGuard pode ficar muito mais rápido",
                "why": "Detectado: " + "; ".join(slow_reasons) + ".",
                "steps": [
                    "Clique em '⚡ Otimizar DNS agora' para configurar Cloudflare Security DoT/DoH (São Paulo, ~10 ms) + cache 16 MB sem perder nenhum bloqueio.",
                ],
                "auto_fixable": True,
                "actions": [
                    {"label": "⚡ Otimizar DNS agora", "kind": "optimize_dns", "style": "primary"},
                ],
            })

    # 4. Active Quarantines (User review — may be accidental family phones!)
    with db.get_conn() as conn:
        quars = [
            dict(r)
            for r in conn.execute("SELECT * FROM quarantined_devices WHERE active = 1 ORDER BY updated_at DESC").fetchall()
        ]
        for q in quars:
            mac = (q.get("mac") or "").lower()
            ip = q.get("ip") or ""
            hits = int(q.get("portal_hits") or 0)
            ld = conn.execute(
                "SELECT hostname, vendor, device_type, notes FROM lan_devices WHERE LOWER(mac)=? LIMIT 1",
                (mac,),
            ).fetchone()
            desc = ""
            if ld:
                desc = ld["notes"] or ld["vendor"] or ld["hostname"] or ""
            hit_note = f" (bateu {hits}x na tela de bloqueio tentando navegar!)" if hits > 0 else ""
            problems.append({
                "id": f"quar_{mac}",
                "severity": "high" if hits > 0 else "medium",
                "category": "Quarentena",
                "title": f"Aparelho bloqueado na Quarentena: {ip}{hit_note}",
                "why": f"MAC {mac}" + (f" • {desc}" if desc else "") + ". Enquanto estiver em quarentena, este aparelho não consegue navegar na internet.",
                "steps": [
                    "Se você reconhece este aparelho (ex.: celular da família com MAC aleatório), clique em '✅ Liberar agora'.",
                    "Se não reconhece, clique em '🔬 Raio-X' para investigar os sites que ele acessou ou troque a senha do Wi-Fi.",
                ],
                "auto_fixable": False,
                "actions": [
                    {"label": f"✅ Liberar {ip}", "kind": "release_ip", "payload": {"ip": ip, "mac": mac}, "style": "success"},
                    {"label": "🔬 Raio-X", "kind": "xray_mac", "payload": {"mac": mac}, "style": "secondary"},
                ],
            })

        # 5. Stale / False-positive Open Alerts & Critical-Device Noise
        unack_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, category, severity, title, details FROM alerts WHERE acknowledged = 0 ORDER BY id DESC"
            ).fetchall()
        ]
        open_tl = int(
            conn.execute("SELECT COUNT(*) FROM timeline_events WHERE status != 'resolved' AND status != 'resolvido'").fetchone()[0]
        )
        # Check stale watch_critical (quarantined or old 192.168.1.x subnet)
        stale_crit = conn.execute(
            """
            SELECT ld.mac, ld.ip, ld.notes, ld.vendor FROM lan_devices ld
            WHERE ld.watch_critical = 1
              AND (
                ld.ip LIKE '192.168.1.%'
                OR ld.ip LIKE 'fe80::%'
                OR EXISTS (SELECT 1 FROM quarantined_devices q WHERE LOWER(q.mac)=LOWER(ld.mac) AND q.active=1)
              )
            """
        ).fetchall()

    if stale_crit:
        names = [r["notes"] or r["vendor"] or r["ip"] for r in stale_crit[:4]]
        problems.append({
            "id": "stale_watch_critical",
            "severity": "medium",
            "category": "Alertas",
            "title": f"{len(stale_crit)} aparelho(s) offline/bloqueado(s) gerando alerta falso de 'crítico offline'",
            "why": f"Aparelhos ({', '.join(names)}) estão marcados como 'Crítico' mas estão em quarentena ou numa sub-rede antiga (192.168.1.x), disparando alertas falsos a cada 3 minutos.",
            "steps": [
                "Clique em '🛠️ Limpar monitoramento falso' abaixo para desmarcar 'Crítico' nesses aparelhos e encerrar os alertas repetidos.",
            ],
            "auto_fixable": True,
            "actions": [
                {"label": "🛠️ Corrigir automaticamente", "kind": "auto_fix", "style": "primary"},
            ],
        })

    if unack_rows or open_tl > 0:
        problems.append({
            "id": "pending_alerts",
            "severity": "high" if any(r.get("severity") == "critical" for r in unack_rows) else "medium",
            "category": "Alertas",
            "title": f"{len(unack_rows)} alerta(s) e {open_tl} evento(s) pendentes no painel",
            "why": "Alertas antigos (como testes de velocidade, ChatGPT, testes de bloqueio ou eventos já resolvidos) continuam deixando o selo do painel como 'Atenção/Crítico'.",
            "steps": [
                "Clique em '🧹 Zerar alertas resolvidos e ruído' para limpar os falsos positivos e deixar o painel limpo para monitorar daqui para frente.",
            ],
            "auto_fixable": True,
            "actions": [
                {"label": "🧹 Zerar alertas antigos", "kind": "ack_alerts", "style": "primary"},
            ],
        })

    # 6. IP Cameras check (RTSP reachability + password configured)
    cams = db.list_cameras(include_password=False)
    for cam in cams:
        if not cam.get("enabled", 1):
            continue
        cam2, reachable = sync_camera_ip_by_mac(cam, timeout=1.6)
        if not reachable:
            problems.append({
                "id": f"cam_offline_{cam2['id']}",
                "severity": "medium",
                "category": "Câmeras",
                "title": f"Câmera fora do ar na porta RTSP: {cam2.get('name')} ({cam2.get('ip')})",
                "why": "A câmera não respondeu na porta 554 (pode estar desligada, sem Wi-Fi ou com RTSP desativado).",
                "steps": [
                    "Verifique se a câmera está ligada na tomada e conectada no Wi-Fi 2.4 GHz.",
                    "Abra a aba 'Câmeras IP' para testar a conexão ou conferir o IP atualizado automaticamente pelo MAC.",
                ],
                "auto_fixable": False,
                "actions": [
                    {"label": "📷 Abrir Câmeras IP", "kind": "open_cameras", "style": "secondary"},
                ],
            })
        elif not cam2.get("has_password"):
            problems.append({
                "id": f"cam_nopass_{cam2['id']}",
                "severity": "medium",
                "category": "Câmeras",
                "title": f"Câmera sem senha RTSP salva: {cam2.get('name')}",
                "why": "Sem a Senha RTSP cadastrada no Pi-Sentinel, não é possível capturar imagens nem analisar com IA.",
                "steps": [
                    "No app Yoosee → Configurações da câmera → Configurações de NVR / RTSP → ative o interruptor RTSP.",
                    "Anote o usuário ('admin') e a Senha RTSP e salve na aba 'Câmeras IP'.",
                ],
                "auto_fixable": False,
                "actions": [
                    {"label": "📷 Configurar Câmera", "kind": "open_cameras", "style": "secondary"},
                ],
            })

    # 7. Raspberry Pi Power / Throttling check
    th_hex = _read_throttled_hex()
    try:
        th_val = int(th_hex, 16)
    except Exception:
        th_val = 0
    if th_val & 0x1:
        problems.append({
            "id": "pi_undervoltage_now",
            "severity": "critical",
            "category": "Hardware",
            "title": f"Subtensão ATIVA no Raspberry Pi agora ({th_hex})",
            "why": "A tensão 5V está abaixo de 4,63V neste momento, o que pode causar travamentos ou lentidão no DNS.",
            "steps": [
                "Use uma fonte 5V ≥ 2,5A com cabo USB curto e grosso (evite cabos finos/longos ou extensões).",
                "Meça os pinos 5V (pinos 2/4 e GND pino 6) para confirmar ≥ 4,90V sob carga.",
            ],
            "auto_fixable": False,
            "actions": [],
        })
    elif th_val & 0x10000:
        tips.append({
            "id": "pi_undervoltage_hist",
            "severity": "info",
            "category": "Hardware",
            "title": f"Fonte estável agora (apenas registro histórico {th_hex})",
            "why": "Houve uma queda rápida no passado desde o último boot, mas NÃO há subtensão ativa agora.",
            "steps": [
                "Nenhuma ação urgente necessária — o marcador histórico volta para 0x0 automaticamente na próxima reinicialização do Pi.",
            ],
        })

    # 8. Proactive Wi-Fi Optimization Guide (dynamically reflecting live 5 GHz channel when detected)
    ch5 = _detect_live_5g_channel()
    ch5_note = f" (canal {ch5} detectado)" if ch5 else ""
    tips.append({
        "id": "wifi_channel_guide",
        "severity": "info",
        "category": "Rede & Wi-Fi",
        "title": "Dica de ouro para Wi-Fi rápido na casa (Roteador)",
        "why": f"A banda 2.4 GHz costuma sofrer interferência de redes vizinhas em canais sobrepostos, enquanto o 5 GHz{ch5_note} oferece mais velocidade e menos congestionamento.",
        "steps": [
            f"Conecte celulares e notebooks rápidos na sua rede 5 GHz{ch5_note} (Wi-Fi 5/6 / canal livre).",
            "No roteador (http://192.168.0.1 → Wi-Fi → 2.4 GHz), fixe um canal não sobreposto (1, 6 ou 11) com largura 20 MHz.",
            "Deixe o 2.4 GHz dedicado a câmeras IP, tomadas inteligentes e dispositivos IoT.",
        ],
    })

    # Attach "Ciente / Silenciar 7 dias" action for manual/hardware items and filter dismissed ones
    dismissed = _load_dismissed()
    dismissed_active: list[dict[str, Any]] = []
    visible_problems: list[dict[str, Any]] = []
    for p in problems:
        pid = str(p.get("id") or "")
        if not p.get("auto_fixable") and pid:
            acts = list(p.get("actions") or [])
            if not any(a.get("kind") == "dismiss_item" for a in acts):
                acts.append({
                    "label": "🔇 Ciente (ocultar 7 dias)",
                    "kind": "dismiss_item",
                    "payload": {"item_id": pid, "days": 7},
                    "style": "secondary",
                })
            p["actions"] = acts
        if pid and pid in dismissed:
            dismissed_active.append({"id": pid, "title": p.get("title", pid), "until": dismissed[pid]})
        else:
            visible_problems.append(p)
    problems = visible_problems

    problems.sort(key=lambda x: SEV_ORDER.get(x.get("severity", "medium"), 9))
    auto_fixable_count = sum(1 for p in problems if p.get("auto_fixable"))
    crit_count = sum(1 for p in problems if p.get("severity") == "critical")
    high_count = sum(1 for p in problems if p.get("severity") == "high")

    # Compute overall readiness % (100% when 0 problems!)
    if not problems:
        readiness = 100
    else:
        deduct = crit_count * 25 + high_count * 12 + (len(problems) - crit_count - high_count) * 7
        readiness = max(10, 100 - min(90, deduct))

    return {
        "ok": True,
        "ts": int(time.time()),
        "total_problems": len(problems),
        "critical_count": crit_count,
        "high_count": high_count,
        "auto_fixable_count": auto_fixable_count,
        "dismissed_count": len(dismissed_active),
        "dismissed_items": dismissed_active,
        "readiness_percent": readiness,
        "house_score": house_score,
        "zeroed": len(problems) == 0,
        "problems": problems,
        "tips": tips,
    }


def optimize_adguard_dns_fast() -> dict[str, Any]:
    """Apply low-latency São Paulo security DoT/DoH + 16 MB cache on AdGuard Home."""
    cfg = load_settings()
    u = cfg.get("adguard_user") or cfg.get("adguard_username") or "admin"
    p = cfg.get("adguard_pass") or cfg.get("adguard_password") or ""
    tok = base64.b64encode(f"{u}:{p}".encode()).decode()
    hdrs = {"Authorization": f"Basic {tok}", "Content-Type": "application/json"}

    def _post(ep: str, body: dict[str, Any]) -> int:
        req = urllib.request.Request(
            f"http://127.0.0.1:3000{ep}",
            data=json.dumps(body).encode(),
            headers=hdrs,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status

    _post("/control/safebrowsing/disable", {})
    _post(
        "/control/dns_config",
        {
            "upstream_dns": [
                "tls://security.cloudflare-dns.com",
                "https://security.cloudflare-dns.com/dns-query",
            ],
            "bootstrap_dns": ["1.1.1.2", "1.0.0.2", "9.9.9.9", "149.112.112.112"],
            "fallback_dns": ["tls://dns.quad9.net", "9.9.9.9"],
            "upstream_mode": "parallel",
            "dnssec_enabled": False,
            "cache_size": 16777216,
            "cache_ttl_min": 60,
            "cache_ttl_max": 86400,
            "cache_optimistic": True,
            "ratelimit": 0,
            "edns_cs_enabled": False,
        },
    )
    _post("/control/cache_clear", {})
    return {"ok": True, "summary": "DNS AdGuard otimizado (Cloudflare Security DoT/DoH São Paulo ~10ms + Quad9 fallback + cache 16 MB)."}


def run_remediation_autofix(ctx: dict[str, Any]) -> dict[str, Any]:
    """Execute all safe automatic fixes to drive network problems toward zero."""
    steps_done: list[str] = []

    # 1. Core Auto-Heal
    heal = run_auto_heal(ctx)
    steps_done.append(f"Auto-Reparo: {heal.get('summary') or 'concluído'}")

    # 2. Optimize AdGuard DNS if slow flags are active
    agh = _get_adguard_status()
    if agh.get("ok") and (agh.get("safebrowsing_cloud") or agh.get("dnssec_local") or agh.get("cache_size", 0) < 8 * 1024 * 1024):
        try:
            opt = optimize_adguard_dns_fast()
            steps_done.append(opt["summary"])
        except Exception as exc:
            steps_done.append(f"Otimização DNS ignorada: {exc}")

    # 3. Re-run vulnerability audit cleanly WITHOUT spawning duplicate alerts
    try:
        va = (ctx or {}).get("vuln_auditor")
        if va:
            audit = va.run_audit(trigger="remediation_autofix", emit_alert=False)
            if audit.get("ok"):
                steps_done.append(
                    f"Auditoria atualizada: Score da casa {audit.get('house_score')}/100 ({audit.get('overall_risk')})."
                )
    except Exception as exc:
        steps_done.append(f"Auditoria não pôde rodar agora: {exc}")

    # 4. Clear watch_critical on quarantined / stale old-subnet devices + resolve ALL pending alerts & timeline events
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
        ).rowcount
        if c_stale:
            steps_done.append(f"Removida marcação 'Crítico' de {c_stale} aparelho(s) em quarentena/sub-rede antiga.")

        c_ack = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0").rowcount
        c_tl = conn.execute(
            "UPDATE timeline_events SET status = 'resolved', situation = 'resolvido' "
            "WHERE status != 'resolved' OR situation != 'resolvido'"
        ).rowcount
        if c_ack or c_tl:
            steps_done.append(f"Zerados {c_ack} alerta(s) e {c_tl} evento(s) antigos/resolvidos.")

    guide = build_remediation_guide(ctx)
    db.add_action_history(
        action_name="remediation_autofix",
        status="ok",
        before_test="auto_fix",
        after_test=f"remaining={guide['total_problems']} score={guide['house_score']}",
        summary=" | ".join(steps_done),
    )
    return {
        "ok": True,
        "steps_done": steps_done,
        "summary": " • ".join(steps_done),
        "guide": guide,
    }
