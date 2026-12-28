"""Read-only diagnostic engine & whitelisted recovery actions for Pi-Sentinel.

All probes run deterministically in Python and return structured evidence with
explicit timestamps, probe origins, missing sources, and next actions.
"""

from __future__ import annotations

import re
import socket
import struct
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from . import db

DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def fmt_ts(ts: int | float | None = None) -> str:
    val = ts if ts is not None else time.time()
    return datetime.fromtimestamp(val).strftime("%d/%m %H:%M:%S")


def is_private_mac(mac: str) -> bool:
    """Check IEEE 802 locally-administered bit (bit 1 of first octet)."""
    try:
        first_octet = int(mac.strip().split(":")[0], 16)
        return bool(first_octet & 0x02)
    except Exception:
        return False


def security_rank(enc: str) -> int:
    e = (enc or "").upper()
    if "WPA3" in e:
        return 4
    if "WPA2" in e:
        return 3
    if "WPA" in e:
        return 2
    if "WEP" in e:
        return 1
    if "ABERTA" in e or "OPEN" in e:
        return 0
    return -1


def has_security_divergence(observed_enc: str, expected_list: list[str]) -> tuple[bool, str]:
    """Return (True, explanation) when an unrecognized BSSID announces materially weaker/divergent security."""
    obs_r = security_rank(observed_enc)
    exp_ranks = [security_rank(x) for x in expected_list if security_rank(x) >= 0]
    if not exp_ranks or obs_r < 0:
        return False, ""
    min_exp = min(exp_ranks)
    # Relevant divergence: Open/WEP imitating WPA/WPA2/WPA3, or WPA1 imitating WPA2/WPA3
    if obs_r < min_exp:
        exp_str = "/".join(sorted(set(expected_list)))
        return True, f"Esperado no inventário: {exp_str}; observado no BSSID não cadastrado: {observed_enc}"
    return False, ""


def get_host_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "192.168.0.102"


def probe_dns_detailed(
    host: str,
    port: int = 53,
    domain: str = "google.com",
    timeout: float = 2.5,
    tested_from: str = "Pi (local)",
) -> dict[str, Any]:
    """Execute a real UDP DNS query and distinguish NOERROR, SERVFAIL, REFUSED, and TIMEOUT."""
    txid = b"\x4a\x7b"
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    packet = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    ts = int(time.time())
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.monotonic()
    try:
        sock.sendto(packet, (host, port))
        resp, _ = sock.recvfrom(1024)
        ms = round((time.monotonic() - t0) * 1000, 1)
        if len(resp) < 12 or resp[:2] != txid:
            return {
                "ok": False,
                "rcode": "INVALID",
                "status_label": "Resposta DNS inválida",
                "latency_ms": ms,
                "target": f"{host}:{port}",
                "domain": domain,
                "tested_from": tested_from,
                "ts": ts,
            }
        rcode_num = resp[3] & 0x0F
        rcode_name = DNS_RCODES.get(rcode_num, f"RCODE_{rcode_num}")
        ancount = struct.unpack_from("!H", resp, 6)[0]
        ok = rcode_num == 0 and ancount > 0
        return {
            "ok": ok,
            "rcode": rcode_name,
            "answers_count": ancount,
            "status_label": f"{rcode_name} ({ancount} resposta(s), {ms} ms)" if ok else f"{rcode_name} ({ms} ms)",
            "latency_ms": ms,
            "target": f"{host}:{port}",
            "domain": domain,
            "tested_from": tested_from,
            "ts": ts,
        }
    except socket.timeout:
        return {
            "ok": False,
            "rcode": "TIMEOUT",
            "status_label": f"TIMEOUT após {timeout}s sem resposta",
            "latency_ms": None,
            "target": f"{host}:{port}",
            "domain": domain,
            "tested_from": tested_from,
            "ts": ts,
        }
    except Exception as exc:
        return {
            "ok": False,
            "rcode": "ERROR",
            "status_label": f"Erro de rede: {exc}",
            "latency_ms": None,
            "target": f"{host}:{port}",
            "domain": domain,
            "tested_from": tested_from,
            "ts": ts,
        }
    finally:
        sock.close()


def read_adguard_unit(event_ts: int | None = None) -> dict[str, Any]:
    """Read-only inspection of AdGuardHome.service unit state and journal logs around event_ts."""
    info: dict[str, Any] = {"active": False, "active_state": "unknown", "sub_state": "", "result": "", "exit_status": "", "logs": []}
    try:
        out = subprocess.run(
            [
                "systemctl", "show", "AdGuardHome.service",
                "-p", "ActiveState", "-p", "SubState", "-p", "Result",
                "-p", "ExecMainStatus", "-p", "StateChangeTimestamp",
            ],
            capture_output=True, text=True, timeout=5, check=False,
        ).stdout
        kv = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        info["active_state"] = kv.get("ActiveState", "unknown")
        info["sub_state"] = kv.get("SubState", "")
        info["result"] = kv.get("Result", "")
        info["exit_status"] = kv.get("ExecMainStatus", "")
        info["state_changed"] = kv.get("StateChangeTimestamp", "")
        info["active"] = info["active_state"] == "active"
    except Exception as exc:
        info["error"] = str(exc)

    try:
        cmd = ["journalctl", "-u", "AdGuardHome.service", "--no-pager", "-n", "18"]
        if event_ts:
            since_str = datetime.fromtimestamp(max(0, event_ts - 180)).strftime("%Y-%m-%d %H:%M:%S")
            until_str = datetime.fromtimestamp(event_ts + 300).strftime("%Y-%m-%d %H:%M:%S")
            cmd = ["journalctl", "-u", "AdGuardHome.service", "--no-pager", "--since", since_str, "--until", until_str, "-n", "18"]
        logs = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False).stdout.strip()
        if not logs:
            logs = subprocess.run(
                ["journalctl", "-u", "AdGuardHome.service", "--no-pager", "-n", "12"],
                capture_output=True, text=True, timeout=5, check=False,
            ).stdout.strip()
        info["logs"] = [ln for ln in logs.splitlines() if ln.strip()][-12:]
    except Exception:
        info["logs"] = []
    return info


def read_port53_listeners() -> dict[str, Any]:
    """Read-only check of processes and interfaces bound to port 53."""
    listeners: list[str] = []
    conflict = False
    try:
        out = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True, timeout=5, check=False).stdout
        for line in out.splitlines():
            if ":53 " in line or ":53\t" in line:
                clean = " ".join(line.split())
                listeners.append(clean)
                if "AdGuardHome" not in clean:
                    conflict = True
    except Exception as exc:
        return {"listeners": [], "port53_open": False, "conflict": False, "error": str(exc)}
    return {
        "listeners": listeners,
        "port53_open": len(listeners) > 0,
        "conflict": conflict,
    }


def read_adguard_yaml_safe() -> dict[str, Any]:
    """Read only non-secret DNS bind & upstream fields from AdGuardHome.yaml."""
    p = Path("/opt/AdGuardHome/AdGuardHome.yaml")
    if not p.exists():
        return {"available": False, "bind_hosts": [], "upstreams": []}
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
        bind_hosts = re.findall(r"(?m)^\s*-\s*([0-9a-fA-F.:]+)\s*$", text.split("bind_hosts:")[1].split("port:")[0]) if "bind_hosts:" in text else []
        upstreams_block = text.split("upstream_dns:")[1].split("bootstrap_dns:")[0] if "upstream_dns:" in text and "bootstrap_dns:" in text else ""
        upstreams = [m.strip() for m in re.findall(r"(?m)^\s*-\s*(.+)$", upstreams_block)]
        return {"available": True, "bind_hosts": bind_hosts, "upstreams": upstreams[:6]}
    except Exception:
        return {"available": False, "bind_hosts": [], "upstreams": []}


def read_firewall_hint() -> str:
    try:
        out = subprocess.run(["iptables", "-S", "INPUT"], capture_output=True, text=True, timeout=4, check=False).stdout
        drops = [ln for ln in out.splitlines() if "53" in ln and ("DROP" in ln or "REJECT" in ln)]
        if drops:
            return f"Regras bloqueando porta 53: {'; '.join(drops)}"
        return "Nenhuma regra iptables bloqueando porta 53 observada"
    except Exception:
        return "Verificação de firewall indisponível"


def _recent_restart_failed(cooldown_sec: int = 180) -> tuple[bool, dict[str, Any] | None]:
    hist = db.list_action_history(limit=5, action_name="restart_adguard")
    if not hist:
        return False, None
    last = hist[0]
    age = int(time.time()) - int(last.get("ts", 0))
    if last.get("status") == "failed" and age <= cooldown_sec:
        return True, last
    return False, last


def evaluate_adguard_diagnosis(
    unit: dict[str, Any],
    port53: dict[str, Any],
    pi_dns: dict[str, Any],
    upstream_dns: dict[str, Any] | None,
    lan_probe: dict[str, Any] | None,
    yaml_cfg: dict[str, Any],
    firewall_hint: str,
    recent_failed_restart: bool = False,
) -> dict[str, Any]:
    """Pure deterministic 4-branch AdGuard/DNS diagnostic evaluator (also unit-testable!)."""
    now = int(time.time())
    pi_ip = get_host_ip()
    missing_sources: list[dict[str, str]] = []

    lan_fresh = bool(lan_probe and lan_probe.get("ts") and (now - int(lan_probe["ts"])) <= 180 and "dns_ok" in lan_probe)
    if not lan_fresh:
        missing_sources.append({
            "source": "Consulta DNS a partir de outro aparelho da LAN",
            "reason": "Nenhum ponto de teste externo reportou recentemente (> 180s ou inativo).",
            "how_to_obtain": f"Inicie o Vigia Externo no PC (watchdog/iniciar-vigia.bat) ou rode 'nslookup google.com {pi_ip}' em outro aparelho da rede.",
        })

    # Branch 1: Unit stopped or failed
    if not unit.get("active"):
        can_restart = not recent_failed_restart
        next_action = (
            "Autorize 'Reiniciar AdGuard' após conferir os logs capturados."
            if can_restart
            else "O reinício anterior não restabeleceu o serviço. Evite novos reinícios em sequência e analise os logs de erro do AdGuardHome."
        )
        return {
            "category": "disponibilidade",
            "confidence": "confirmado",
            "impact": "Resolução DNS local indisponível para aparelhos apontados ao Pi.",
            "situation": "em_analise",
            "severity": "critical",
            "finding": f"Unidade AdGuardHome.service não está ativa (estado: {unit.get('active_state')}/{unit.get('sub_state')}, resultado: {unit.get('result')}).",
            "next_action": next_action,
            "last_verification": f"Testado no Pi ({pi_ip}) às {fmt_ts(now)}: unidade {unit.get('active_state')}; DNS {pi_dns.get('status_label')}.",
            "can_restart_adguard": can_restart,
            "restart_blocked_reason": "Reinício anterior falhou recentemente; reinícios em sequência bloqueados." if not can_restart else "",
            "missing_sources": missing_sources,
            "checks": {
                "unit": unit,
                "port53": port53,
                "pi_dns": pi_dns,
                "lan_probe": lan_probe if lan_fresh else None,
            },
        }

    # Branch 2: Service active, but DNS fails on Pi -> MUST STAY OPEN!
    if not pi_dns.get("ok"):
        cause_hints: list[str] = []
        if not port53.get("port53_open"):
            cause_hints.append("porta 53 sem processo escutando")
        if port53.get("conflict"):
            cause_hints.append("outro processo está ocupando a porta 53")
        if pi_dns.get("rcode") == "SERVFAIL":
            cause_hints.append("erro SERVFAIL (verifique servidores DNS a montante / DNSSEC)")
        if upstream_dns and not upstream_dns.get("ok"):
            cause_hints.append(f"servidor a montante {upstream_dns.get('target')} sem resposta ({upstream_dns.get('status_label')})")
        detail = "; ".join(cause_hints) if cause_hints else f"falha {pi_dns.get('status_label')}"
        can_restart = (not port53.get("conflict")) and (not recent_failed_restart) and (not port53.get("port53_open"))
        return {
            "category": "disponibilidade",
            "confidence": "confirmado",
            "impact": "AdGuardHome está ativo, porém consultas DNS no Pi estão falhando.",
            "situation": "em_analise",  # Acceptance rule: NEVER auto-resolve while DNS fails!
            "severity": "critical",
            "finding": f"AdGuardHome ativo, mas consulta DNS no Pi falhou ({pi_dns.get('status_label')}). Causa provável: {detail}.",
            "next_action": (
                "Verifique conflito na porta 53, configuração de escuta e servidores DNS a montante em AdGuardHome.yaml antes de reiniciar."
                if not can_restart
                else "Porta 53 não está vinculada apesar da unidade ativa; confira logs e considere reiniciar o AdGuard."
            ),
            "last_verification": f"Testado no Pi ({pi_ip}) às {fmt_ts(now)}: unidade active, mas DNS retornou {pi_dns.get('status_label')}.",
            "can_restart_adguard": can_restart,
            "restart_blocked_reason": "Conflito de porta ou falha a montante detectada; reinício isolado não resolve." if not can_restart else "",
            "missing_sources": missing_sources,
            "checks": {
                "unit": unit,
                "port53": port53,
                "pi_dns": pi_dns,
                "upstream_dns": upstream_dns,
                "adguard_yaml": yaml_cfg,
                "lan_probe": lan_probe if lan_fresh else None,
            },
        }

    # Branch 3: Works on Pi, but fails from external LAN probe!
    if lan_fresh and not lan_probe.get("dns_ok"):
        return {
            "category": "disponibilidade",
            "confidence": "confirmado",
            "impact": f"DNS funciona localmente no Pi, mas falhou a partir do aparelho da LAN ({lan_probe.get('host', 'PC')}).",
            "situation": "em_analise",
            "severity": "high",
            "finding": f"Divergência Pi vs LAN: Pi responde ({pi_dns.get('status_label')}), mas {lan_probe.get('host')} recebeu erro ({lan_probe.get('dns_detail')}).",
            "next_action": "Verifique bind_hosts no AdGuardHome.yaml, conectividade da interface eth0, firewall na porta 53 e o DNS anunciado pelo DHCP no roteador.",
            "last_verification": f"Pi ({pi_ip}): {pi_dns.get('status_label')} | LAN ({lan_probe.get('host')}): FALHA ({lan_probe.get('dns_detail')}).",
            "can_restart_adguard": False,
            "restart_blocked_reason": "DNS já responde localmente no Pi; o bloqueio está no acesso pela LAN.",
            "missing_sources": missing_sources,
            "checks": {
                "unit": unit,
                "port53": port53,
                "pi_dns": pi_dns,
                "lan_probe": lan_probe,
                "adguard_yaml": yaml_cfg,
                "firewall": firewall_hint,
            },
        }

    # Branch 4: DNS works!
    if lan_fresh and lan_probe.get("dns_ok"):
        verif_msg = (
            f"DNS operacional no Pi ({pi_ip}: {pi_dns.get('status_label')}) "
            f"e verificado pela LAN ({lan_probe.get('host')}: {lan_probe.get('dns_detail')}) às {fmt_ts(now)}."
        )
        finding_msg = f"AdGuardHome ativo e resolução DNS validada no Pi e pela LAN ({lan_probe.get('host')})."
        next_act = "Nenhuma ação corretiva necessária. Serviço respondendo normalmente no Pi e na LAN."
    else:
        verif_msg = (
            f"DNS responde no Pi. Acesso pela LAN ainda não verificado "
            f"(testado em {pi_ip} às {fmt_ts(now)}: {pi_dns.get('status_label')})."
        )
        finding_msg = "DNS responde no Pi. Acesso pela LAN ainda não verificado."
        next_act = f"Não reinicie o AdGuard (serviço já responde no Pi). Valide o acesso a partir de outro aparelho da LAN (ex.: Vigia Externo ou nslookup google.com {pi_ip})."

    return {
        "category": "disponibilidade",
        "confidence": "confirmado",
        "impact": "Sem indisponibilidade ativa no Pi neste momento.",
        "situation": "resolvido",
        "severity": "ok",
        "finding": finding_msg,
        "next_action": next_act,
        "last_verification": verif_msg,
        "can_restart_adguard": False,
        "restart_blocked_reason": "Serviço já está operacional; reinício desnecessário.",
        "missing_sources": missing_sources,
        "checks": {
            "unit": unit,
            "port53": port53,
            "pi_dns": pi_dns,
            "lan_probe": lan_probe if lan_fresh else None,
        },
    }


def diagnose_adguard_live(event: dict[str, Any] | None = None, lan_probe: dict[str, Any] | None = None) -> dict[str, Any]:
    pi_ip = get_host_ip()
    ev_ts = event.get("ts") if event else None
    unit = read_adguard_unit(event_ts=ev_ts)
    port53 = read_port53_listeners()
    pi_dns = probe_dns_detailed(pi_ip, 53, "google.com", tested_from=f"Pi ({pi_ip})")
    upstream_dns = None
    if unit.get("active") and not pi_dns.get("ok"):
        upstream_dns = probe_dns_detailed("1.1.1.1", 53, "google.com", tested_from=f"Pi ({pi_ip}) -> upstream")
    yaml_cfg = read_adguard_yaml_safe()
    fw = read_firewall_hint()
    failed_recent, _ = _recent_restart_failed()
    return evaluate_adguard_diagnosis(
        unit=unit,
        port53=port53,
        pi_dns=pi_dns,
        upstream_dns=upstream_dns,
        lan_probe=lan_probe,
        yaml_cfg=yaml_cfg,
        firewall_hint=fw,
        recent_failed_restart=failed_recent,
    )


def execute_restart_adguard(
    event_id: int | None,
    confirmed: bool,
    lan_probe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Registered, confirmation-gated backend action for AdGuardHome.service with before/after verification."""
    if not confirmed:
        return {
            "ok": False,
            "error": "Confirmação explícita do operador obrigatória (a ação pode interromper brevemente o DNS).",
        }

    failed_recent, last_attempt = _recent_restart_failed(cooldown_sec=180)
    if failed_recent:
        return {
            "ok": False,
            "blocked": True,
            "error": (
                f"Reinício bloqueado para evitar loop: tentativa anterior às {fmt_ts(last_attempt['ts'])} "
                "não restabeleceu o DNS. Inspecione os logs e conflitos da porta 53 antes de tentar novamente."
            ),
        }

    pi_ip = get_host_ip()
    ev = db.get_timeline_event(event_id) if event_id else None

    # 1. BEFORE test
    before_unit = read_adguard_unit(ev.get("ts") if ev else None)
    before_dns = probe_dns_detailed(pi_ip, 53, "google.com", tested_from=f"Pi ({pi_ip})")
    before_test = {
        "ts": int(time.time()),
        "when": fmt_ts(),
        "tested_from": f"Pi ({pi_ip})",
        "unit_state": f"{before_unit.get('active_state')}/{before_unit.get('sub_state')}",
        "dns_ok": before_dns["ok"],
        "dns_result": before_dns["status_label"],
        "lan_probe": lan_probe if (lan_probe and (time.time() - int(lan_probe.get("ts", 0))) <= 180) else None,
    }

    if event_id:
        db.update_timeline_event(event_id, situation="em_correcao", status="investigating")

    # 2. Registered command ONLY
    proc = subprocess.run(
        ["systemctl", "restart", "AdGuardHome.service"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    time.sleep(3.5)

    # 3. AFTER test
    after_diag = diagnose_adguard_live(event=ev, lan_probe=lan_probe)
    after_dns = after_diag["checks"]["pi_dns"]
    after_unit = after_diag["checks"]["unit"]
    after_test = {
        "ts": int(time.time()),
        "when": fmt_ts(),
        "tested_from": f"Pi ({pi_ip})",
        "unit_state": f"{after_unit.get('active_state')}/{after_unit.get('sub_state')}",
        "dns_ok": after_dns["ok"],
        "dns_result": after_dns["status_label"],
        "lan_verified": bool(after_diag["checks"].get("lan_probe") and after_diag["checks"]["lan_probe"].get("dns_ok")),
        "lan_note": after_diag["last_verification"],
    }

    success = bool(proc.returncode == 0 and after_unit.get("active") and after_dns["ok"])
    action_status = "ok" if success else "failed"
    summary = (
        f"Reinício autorizado de AdGuardHome concluído às {after_test['when']}. "
        f"Antes ({before_test['tested_from']}): {before_test['dns_result']}. "
        f"Depois ({after_test['tested_from']}): {after_test['dns_result']}. "
        f"{after_diag['last_verification']}"
    )

    audit = db.add_action_history(
        action_name="restart_adguard",
        status=action_status,
        before_test=before_test,
        after_test=after_test,
        summary=summary,
        event_id=event_id,
    )

    # Persist into timeline with before & after tests + sources
    db.add_timeline_event(
        kind="service_up" if success else "service_down",
        severity="ok" if success else "critical",
        title=(
            f"Correção autorizada: AdGuard reiniciado às {datetime.now().strftime('%Hh%M')}"
            if success
            else f"Reinício do AdGuard não restabeleceu o DNS às {datetime.now().strftime('%Hh%M')}"
        ),
        question=after_diag["last_verification"],
        evidence={
            "acao": "restart_adguard (autorizada pelo operador)",
            "antes_origem": before_test["tested_from"],
            "antes_hora": before_test["when"],
            "antes_dns": f"{before_test['unit_state']} | {before_test['dns_result']}",
            "depois_origem": after_test["tested_from"],
            "depois_hora": after_test["when"],
            "depois_dns": f"{after_test['unit_state']} | {after_test['dns_result']}",
            "verificacao_lan": after_diag["last_verification"],
        },
        entity_type="service",
        entity_id="adguard_dns",
        status="resolved" if success else "open",
        source_id=f"action_restart_ag_{audit['id']}",
        dedupe_seconds=0,
        sensor="operator_action",
        category="disponibilidade",
        confidence="confirmado",
        impact=after_diag["impact"],
        situation="resolvido" if success else "em_analise",
        last_check_result={
            **after_diag,
            "before_test": before_test,
            "after_test": after_test,
        },
    )

    if event_id:
        db.update_timeline_event(
            event_id,
            status="resolved" if success else "open",
            situation="resolvido" if success else "em_analise",
            impact=after_diag["impact"],
            last_check_result={
                **after_diag,
                "before_test": before_test,
                "after_test": after_test,
            },
        )
        if success:
            db.acknowledge_alerts_by_source("alert_svc_down_adguard_dns")

    return {
        "ok": success,
        "status": action_status,
        "summary": summary,
        "before_test": before_test,
        "after_test": after_test,
        "diagnosis": after_diag,
        "audit_id": audit["id"],
    }


def diagnose_wifi_event(event: dict[str, Any], wids_status: dict[str, Any]) -> dict[str, Any]:
    """Read-only Wi-Fi / Evil Twin diagnostic comparing observed BSSIDs against legitimate inventory."""
    now = int(time.time())
    ev_data = event.get("evidence") or {}
    bssid = (event.get("entity_id") or ev_data.get("bssid") or ev_data.get("bssid_suspeito") or "").lower().strip()
    ssid = ev_data.get("ssid") or ""

    if not ssid and bssid:
        for ap in db.list_wifi_aps(recent_seconds=86400 * 7):
            if ap["bssid"].lower() == bssid:
                ssid = ap["ssid"]
                break

    observed_aps = db.list_wifi_aps_by_ssid(ssid) if ssid else []
    inventory = db.list_wifi_inventory(ssid) if ssid else []
    inv_bssids = {row["bssid"].lower(): row for row in inventory}
    expected_secs = [row["expected_security"] for row in inventory if row.get("expected_security")]
    # Also consider trusted APs' security if inventory doesn't specify expected_security yet
    if not expected_secs:
        expected_secs = [ap["encryption"] for ap in observed_aps if ap.get("trusted") and ap.get("encryption")]

    missing_sources: list[dict[str, str]] = []
    if not inventory:
        missing_sources.append({
            "source": f"Inventário de BSSIDs legítimos para '{ssid or 'SSID'}'",
            "reason": "Nenhum BSSID cadastrado no inventário por ponto de acesso e banda.",
            "how_to_obtain": "Verifique os endereços MAC/BSSID no painel do roteador, repetidor ou sistema mesh e cadastre cada ponto legítimo no inventário Wi-Fi.",
        })

    unrecognized: list[dict[str, Any]] = []
    divergent: list[tuple[dict[str, Any], str]] = []
    ap_summary_rows: list[dict[str, Any]] = []
    for ap in observed_aps:
        ab = ap["bssid"].lower()
        in_inv = ab in inv_bssids
        ap_summary_rows.append({
            "bssid": ab,
            "canal": ap.get("channel"),
            "banda": ap.get("band"),
            "seguranca": ap.get("encryption"),
            "sinal_dbm": ap.get("rssi"),
            "ultima_observacao": fmt_ts(ap.get("last_seen")),
            "no_inventario": "Sim (" + (inv_bssids[ab].get("ap_role") or "cadastrado") + ")" if in_inv else "Fora do inventário",
        })
        if not in_inv:
            unrecognized.append(ap)
            is_div, div_reason = has_security_divergence(ap.get("encryption", ""), expected_secs)
            if is_div:
                divergent.append((ap, div_reason))

    deauths = int(wids_status.get("deauth_events_total", 0))
    already_confirmed = event.get("confidence") == "confirmado"

    if not unrecognized and observed_aps:
        return {
            "category": "inventario",
            "confidence": "confirmado",
            "impact": "Todos os BSSIDs observados constam no inventário legítimo.",
            "situation": "resolvido",
            "severity": "ok",
            "title": f"Inventário Wi-Fi validado — {ssid}",
            "finding": f"Todos os {len(observed_aps)} BSSID(s) observados para '{ssid}' estão cadastrados no inventário.",
            "next_action": "Nenhuma ação necessária.",
            "last_verification": f"Verificado pelo Radar Wi-Fi (wlan1) às {fmt_ts(now)}: {len(observed_aps)} BSSID(s) no inventário.",
            "missing_sources": missing_sources,
            "observed_bssids": ap_summary_rows,
            "inventory": inventory,
            "can_confirm_impersonation": False,
        }

    if divergent:
        div_text = "; ".join(f"{ap['bssid']} ({reason})" for ap, reason in divergent)
        return {
            "category": "seguranca",
            "confidence": "confirmado" if already_confirmed else "suspeito",
            "impact": f"Aparelhos buscando '{ssid}' podem tentar conectar a um ponto de acesso com segurança divergente.",
            "situation": "em_analise",
            "severity": "critical",
            "title": f"Suspeita de imitação de rede — {ssid}",
            "finding": f"BSSID fora do inventário com divergência de segurança relevante em '{ssid}': {div_text}.",
            "next_action": (
                "Confira a associação dos aparelhos afetados, evite o ponto suspeito durante a investigação "
                "e valide os BSSIDs no inventário do roteador, repetidor ou mesh. Confirme a imitação apenas com evidência adicional."
            ),
            "last_verification": f"Radar Wi-Fi (wlan1) às {fmt_ts(now)}: {len(observed_aps)} BSSID(s) observados, {len(divergent)} com divergência de segurança, {deauths} deauth(s) vistos.",
            "missing_sources": missing_sources,
            "observed_bssids": ap_summary_rows,
            "inventory": inventory,
            "can_confirm_impersonation": not already_confirmed,
        }

    # Same SSID, unrecognized BSSID(s), NO security divergence -> "Ponto de acesso não reconhecido"
    bssid_list_txt = ", ".join(f"{ap['bssid']} (ch {ap.get('channel')}, {ap.get('encryption')})" for ap in observed_aps)
    return {
        "category": "inventario",
        "confidence": "observado",
        "impact": "Sem evidência de divergência de segurança ou ataque ativo; pode tratar-se de repetidor, nó mesh ou segundo rádio do próprio roteador.",
        "situation": "em_analise",
        "severity": "medium",
        "title": f"Ponto de acesso não reconhecido — {ssid}",
        "finding": f"Observados {len(observed_aps)} BSSID(s) em '{ssid}' ({bssid_list_txt}) sem divergência de segurança, porém fora do inventário cadastrado.",
        "next_action": (
            f"Compare os BSSIDs observados com o inventário do roteador, repetidor ou mesh (por ponto de acesso e banda). "
            "Se for legítimo, cadastre no inventário Wi-Fi; se não reconhecer, confira a associação dos aparelhos afetados e evite esse ponto durante a investigação."
        ),
        "last_verification": f"Radar Wi-Fi (wlan1) às {fmt_ts(now)}: mesma segurança anunciada entre os BSSIDs; {deauths} deauth(s) na sessão.",
        "missing_sources": missing_sources,
        "observed_bssids": ap_summary_rows,
        "inventory": inventory,
        "can_confirm_impersonation": False,  # Requires additional evidence, not just duplicate SSID!
    }


def diagnose_lan_device_event(event: dict[str, Any], adguard_client: Any = None) -> dict[str, Any]:
    """Read-only LAN device investigation with Tuya & Private Wi-Fi MAC heuristics."""
    now = int(time.time())
    ev_data = event.get("evidence") or {}
    mac = (event.get("entity_id") or ev_data.get("mac") or "").lower().strip()
    dev = next((d for d in db.list_lan_devices() if d["mac"].lower() == mac), None)

    ip = (dev.get("ip") if dev else ev_data.get("ip")) or ""
    vendor = (dev.get("vendor") if dev else ev_data.get("fabricante")) or "Desconhecido"
    hostname = (dev.get("hostname") if dev else ev_data.get("hostname")) or ""
    dhcp_name = hostname if (hostname and hostname != ip) else "Não informado pelo DHCP"
    first_seen = dev.get("first_seen") if dev else event.get("ts")
    last_seen = dev.get("last_seen") if dev else event.get("ts")
    priv_mac = is_private_mac(mac) if mac else False
    is_tuya = "tuya" in vendor.lower()

    # Check live kernel ARP neighbor state
    arp_state = "Não consta na tabela ARP atual"
    if ip:
        try:
            out = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=4, check=False).stdout.strip()
            if out:
                arp_state = out
        except Exception:
            arp_state = "Consulta ARP indisponível"

    # Check recent DNS queries from this IP (if AdGuard available)
    dns_domains: list[str] = []
    if adguard_client and ip:
        try:
            logs = adguard_client.querylog(limit=100)
            seen: set[str] = set()
            for item in logs:
                if item.get("client") == ip:
                    dom = (item.get("question") or {}).get("name", "").rstrip(".")
                    if dom and dom not in seen:
                        seen.add(dom)
                        dns_domains.append(dom)
                    if len(dns_domains) >= 8:
                        break
        except Exception:
            pass

    missing_sources = [
        {
            "source": "Tabela DHCP / clientes conectados do roteador",
            "reason": "O Pi não tem acesso direto à tabela administrativa do roteador.",
            "how_to_obtain": f"Acesse o painel do roteador (192.168.0.1) e confirme o MAC {mac} e o nome DHCP associado antes de qualquer ação de isolamento.",
        }
    ]
    if not dns_domains:
        missing_sources.append({
            "source": f"Histórico DNS do aparelho ({ip})",
            "reason": "Nenhuma consulta recente deste IP registrada no AdGuard Home.",
            "how_to_obtain": f"Verifique se o aparelho usa o Pi ({get_host_ip()}) como DNS via DHCP.",
        })

    specific_steps: list[str] = []
    if is_tuya:
        specific_steps.append(
            f"Compare o registro Tuya ({vendor}, MAC {mac}) com os aparelhos inteligentes cadastrados no aplicativo Tuya/Smart Life (tomadas, lâmpadas, sensores ou interruptores)."
        )
    if priv_mac:
        specific_steps.append(
            f"O MAC {mac} possui bit de administração local (endereço Wi-Fi privado). Compare este MAC com o endereço Wi-Fi privado informado nas configurações de Wi-Fi dos aparelhos conhecidos (celulares, tablets ou notebooks)."
        )
    if not specific_steps:
        specific_steps.append(
            f"Verifique qual aparelho da casa corresponde ao IP {ip}, MAC {mac} e fabricante estimado '{vendor}'."
        )
    specific_steps.append(
        "Se reconhecer, marque como reconhecido e dê um nome. Para qualquer isolamento ou bloqueio, confirme primeiro o MAC no registro atual do roteador e execute a ação explicitamente no roteador."
    )

    trusted_val = int(dev.get("trusted", 0)) if dev else 0
    sit = "resolvido" if trusted_val == 1 else "em_analise"
    finding = (
        f"Dispositivo novo — identificação pendente ({ip}, MAC {mac}). "
        + ("Endereço Wi-Fi privado (MAC localmente administrado) detectado." if priv_mac else f"Fabricante estimado: {vendor}.")
    )

    return {
        "category": "inventario",
        "confidence": "observado",
        "impact": "Sem evidência de impacto operacional ou tráfego malicioso.",
        "situation": sit,
        "severity": "ok" if trusted_val == 1 else "medium",
        "title": f"Dispositivo novo — identificação pendente ({ip})",
        "finding": finding,
        "next_action": " ".join(specific_steps),
        "last_verification": f"Verificado via ARP/LAN no Pi às {fmt_ts(now)}: {arp_state}.",
        "missing_sources": missing_sources,
        "device_evidence": {
            "ip": ip,
            "mac": mac,
            "mac_privado": "Sim (endereço Wi-Fi privado)" if priv_mac else "Não (MAC de fábrica)",
            "fabricante_estimado": vendor,
            "nome_dhcp": dhcp_name,
            "primeira_observacao": fmt_ts(first_seen),
            "ultima_observacao": fmt_ts(last_seen),
            "estado_arp": arp_state,
            "consultas_dns_recentes": ", ".join(dns_domains) if dns_domains else "Nenhuma registrada no AdGuard",
        },
    }
