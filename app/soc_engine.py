"""Pi-Sentinel SOC Correlation Engine, MITRE ATT&CK Mapper & Case KPI Calculator.

Ultra-lean pure-Python stdlib implementation (<4 MB RAM on Raspberry Pi 3B):
- Maps security telemetry from all sensors (Honeypot, ARP Guard, Wi-Fi WIDS, AdGuard DNS,
  SSH/Panel Brute-Force, Vuln Auditor, Syslog, Windows Endpoint Agent) to MITRE ATT&CK tactics & techniques.
- Correlates related signals sharing an entity (MAC / IP / host) inside a sliding time window
  into a single deduplicated SOC Case (`soc_cases`) with automatic multi-stage risk escalation.
- Computes real SOC operational KPIs: MTTD, MTTR, open caseload, True/False Positive ratio,
  and top MITRE ATT&CK techniques.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from typing import Any

from . import db
from .config import DATA_DIR, load_settings

CUSTOM_RULES_FILE = DATA_DIR / "soc_rules.json"

SEVERITY_RANK: dict[str, int] = {
    "info": 1,
    "warn": 2,
    "warning": 2,
    "high": 3,
    "critical": 4,
}

# Built-in MITRE ATT&CK Enterprise mapping for Pi-Sentinel sensors & SIEM/EDR events
MITRE_MAP: dict[str, dict[str, Any]] = {
    "honeypot": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "base_score": 65,
        "severity": "critical",
    },
    "arp_spoof": {
        "id": "T1557.002",
        "name": "ARP Cache Poisoning",
        "tactic": "Credential Access",
        "base_score": 80,
        "severity": "critical",
    },
    "arp_gateway": {
        "id": "T1557.002",
        "name": "ARP Cache Poisoning",
        "tactic": "Credential Access",
        "base_score": 85,
        "severity": "critical",
    },
    "ssh_bruteforce": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "base_score": 65,
        "severity": "critical",
    },
    "auth_bruteforce": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "base_score": 65,
        "severity": "critical",
    },
    "dns_threat": {
        "id": "T1071.004",
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "base_score": 60,
        "severity": "high",
    },
    "wifi_deauth": {
        "id": "T1498",
        "name": "Network Denial of Service",
        "tactic": "Impact",
        "base_score": 70,
        "severity": "critical",
    },
    "wifi_eviltwin": {
        "id": "T1557",
        "name": "Adversary-in-the-Middle",
        "tactic": "Credential Access",
        "base_score": 75,
        "severity": "critical",
    },
    "vuln_critical": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "base_score": 55,
        "severity": "high",
    },
    "lan_new_device": {
        "id": "T1200",
        "name": "Hardware Additions",
        "tactic": "Initial Access",
        "base_score": 25,
        "severity": "warn",
    },
    "syslog_auth_fail": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "base_score": 55,
        "severity": "high",
    },
    "syslog_portscan": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "base_score": 50,
        "severity": "high",
    },
    "syslog_priv_esc": {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "base_score": 70,
        "severity": "critical",
    },
    "win_4625": {
        "id": "T1110",
        "name": "Brute Force (Windows Logon Failure)",
        "tactic": "Credential Access",
        "base_score": 55,
        "severity": "high",
    },
    "win_4720": {
        "id": "T1136.001",
        "name": "Create Account: Local Account",
        "tactic": "Persistence",
        "base_score": 70,
        "severity": "critical",
    },
    "win_4732": {
        "id": "T1098",
        "name": "Account Manipulation (Admin Group)",
        "tactic": "Persistence",
        "base_score": 75,
        "severity": "critical",
    },
    "win_7045": {
        "id": "T1543.003",
        "name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
        "base_score": 65,
        "severity": "high",
    },
    "win_4698": {
        "id": "T1053.005",
        "name": "Scheduled Task/Job",
        "tactic": "Persistence",
        "base_score": 60,
        "severity": "high",
    },
}


def load_custom_mitre_rules() -> dict[str, dict[str, Any]]:
    """Allow operator-defined JSON detection/MITRE mappings in data/soc_rules.json."""
    rules = dict(MITRE_MAP)
    if CUSTOM_RULES_FILE.exists():
        try:
            extra = json.loads(CUSTOM_RULES_FILE.read_text(encoding="utf-8"))
            if isinstance(extra, dict):
                for k, v in extra.items():
                    if isinstance(v, dict) and v.get("id"):
                        rules[str(k).strip().lower()] = v
        except Exception:
            pass
    return rules


def classify_mitre(kind: str, sensor: str = "", title: str = "", source_id: str = "") -> dict[str, Any]:
    """Map an internal alert/event to a MITRE ATT&CK technique."""
    rules = load_custom_mitre_rules()
    k = (kind or "").strip().lower()
    if k in rules:
        return dict(rules[k])

    blob = f"{k} {sensor} {source_id} {title}".lower()
    if "hp_" in blob or "honeypot" in blob:
        return dict(rules["honeypot"])
    if "arp_" in blob or "spoof" in blob or "mitm" in blob:
        return dict(rules["arp_spoof"])
    if "ssh_bf" in blob or "força bruta ssh" in blob:
        return dict(rules["ssh_bruteforce"])
    if "auth_bf" in blob or "força bruta no login" in blob:
        return dict(rules["auth_bruteforce"])
    if "deauth" in blob:
        return dict(rules["wifi_deauth"])
    if "eviltwin" in blob or "evil twin" in blob or "imitação" in blob:
        return dict(rules["wifi_eviltwin"])
    if "dns" in blob and any(w in blob for w in ("malware", "phishing", "ameaça", "threat", "safebrowsing")):
        return dict(rules["dns_threat"])
    if "vuln" in blob or "upnp" in blob:
        return dict(rules["vuln_critical"])
    if "lan_new" in blob or "dispositivo novo" in blob:
        return dict(rules["lan_new_device"])
    return {
        "id": "T1082",
        "name": "System/Network Anomaly",
        "tactic": "Discovery",
        "base_score": 30,
        "severity": "warn",
    }


def _max_severity(a: str, b: str) -> str:
    ra = SEVERITY_RANK.get((a or "info").lower(), 1)
    rb = SEVERITY_RANK.get((b or "info").lower(), 1)
    return a if ra >= rb else b


def ingest_security_signal(
    *,
    kind: str,
    sensor: str,
    title: str,
    entity_id: str,
    entity_type: str = "host",
    severity: str = "warn",
    source_id: str = "",
    details: dict[str, Any] | None = None,
    ts: int | None = None,
) -> dict[str, Any]:
    """Correlate a security signal into a new or existing open SOC Case."""
    now = int(ts or time.time())
    s = load_settings()
    window_sec = int(s.get("soc_correlation_window_sec") or 1800)

    ent = (entity_id or "").strip().lower() or f"sensor:{sensor or 'unknown'}"
    mitre = classify_mitre(kind, sensor=sensor, title=title, source_id=source_id)
    sig_sev = _max_severity(severity, str(mitre.get("severity") or "warn"))
    mitre_entry = {
        "id": mitre["id"],
        "name": mitre["name"],
        "tactic": mitre["tactic"],
    }

    existing = db.find_open_soc_case(ent, window_sec=window_sec)
    if existing:
        case_id = int(existing["id"])
        db.append_soc_case_event(
            case_id,
            sensor=sensor or "soc",
            kind=kind or "signal",
            severity=sig_sev,
            title=title,
            mitre_id=mitre["id"],
            mitre_tactic=mitre["tactic"],
            details=details,
            ts=now,
        )
        sensors = sorted(set([*(existing.get("sensors") or []), sensor or "soc"]))
        tactics = sorted(set([*(existing.get("mitre_tactics") or []), mitre["tactic"]]))
        techs_by_id: dict[str, dict[str, Any]] = {}
        for t in existing.get("mitre_techniques") or []:
            if isinstance(t, dict) and t.get("id"):
                techs_by_id[t["id"]] = t
        techs_by_id[mitre["id"]] = mitre_entry
        techniques = list(techs_by_id.values())

        new_count = int(existing.get("event_count") or 1) + 1
        # Multi-sensor / multi-tactic correlation escalates risk & severity automatically
        multi_sensor_bonus = max(0, (len(sensors) - 1) * 18)
        multi_tactic_bonus = max(0, (len(tactics) - 1) * 12)
        freq_bonus = min(15, (new_count - 1) * 3)
        base_score = max(int(existing.get("risk_score") or 30), int(mitre.get("base_score") or 35))
        new_score = min(100, base_score + multi_sensor_bonus + multi_tactic_bonus + freq_bonus)

        new_sev = _max_severity(str(existing.get("severity") or "warn"), sig_sev)
        if len(sensors) >= 2 and new_score >= 70:
            new_sev = "critical"

        if len(sensors) >= 2:
            new_title = f"Atividade correlacionada ({len(sensors)} sensores) em {ent}: {', '.join(tactics[:3])}"
        else:
            new_title = existing.get("title") or title

        updated = db.update_soc_case_correlation(
            case_id,
            title=new_title,
            severity=new_sev,
            risk_score=new_score,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            sensors=sensors,
            event_count=new_count,
        )
        return updated or existing

    case = db.create_soc_case(
        case_key=f"{ent}:{mitre['id']}:{now // max(60, window_sec)}",
        title=title,
        entity_id=ent,
        entity_type=entity_type,
        severity=sig_sev,
        risk_score=int(mitre.get("base_score") or 35),
        mitre_tactics=[mitre["tactic"]],
        mitre_techniques=[mitre_entry],
        sensors=[sensor or "soc"],
        first_event_at=now,
    )
    db.append_soc_case_event(
        int(case["id"]),
        sensor=sensor or "soc",
        kind=kind or "signal",
        severity=sig_sev,
        title=title,
        mitre_id=mitre["id"],
        mitre_tactic=mitre["tactic"],
        details=details,
        ts=now,
    )
    return case


def correlate_recent_timeline(hours: int = 24) -> dict[str, Any]:
    """Backfill/correlate recent open security timeline events into SOC cases."""
    since = int(time.time()) - max(1, int(hours)) * 3600
    events = db.list_timeline_events(limit=120)
    processed = 0
    for ev in reversed(events):
        if int(ev.get("ts") or 0) < since:
            continue
        if (ev.get("category") or "").lower() != "seguranca":
            continue
        if (ev.get("status") or "").lower() in ("resolved", "dismissed"):
            continue
        ent = str(ev.get("entity_id") or ev.get("source_id") or "").strip()
        if not ent:
            continue
        ingest_security_signal(
            kind=str(ev.get("kind") or "security_event"),
            sensor=str(ev.get("sensor") or "timeline"),
            title=str(ev.get("title") or "Evento de segurança"),
            entity_id=ent,
            entity_type=str(ev.get("entity_type") or "host"),
            severity=str(ev.get("severity") or "warn"),
            source_id=str(ev.get("source_id") or ""),
            details={"timeline_event_id": ev.get("id")},
            ts=int(ev.get("ts") or time.time()),
        )
        processed += 1
    return {"processed": processed, "metrics": compute_soc_metrics()}


def compute_soc_metrics() -> dict[str, Any]:
    """Compute operational SOC KPIs (MTTD, MTTR, caseload, TP/FP ratio, top MITRE techniques)."""
    cases = db.list_soc_cases(limit=300)
    now = int(time.time())
    open_cases = [c for c in cases if c["status"] in db.OPEN_CASE_STATUSES]
    crit_open = sum(1 for c in open_cases if c["severity"] == "critical")
    high_open = sum(1 for c in open_cases if c["severity"] == "high")

    triage_deltas = [
        max(0, int(c["triaged_at"]) - int(c["first_event_at"]))
        for c in cases
        if int(c.get("triaged_at") or 0) > 0 and int(c.get("first_event_at") or 0) > 0
    ]
    resolve_deltas = [
        max(0, int(c["resolved_at"]) - int(c["first_event_at"]))
        for c in cases
        if c["status"] in ("resolved", "false_positive")
        and int(c.get("resolved_at") or 0) > 0
        and int(c.get("first_event_at") or 0) > 0
    ]

    mttd_sec = round(sum(triage_deltas) / len(triage_deltas)) if triage_deltas else 0
    mttr_sec = round(sum(resolve_deltas) / len(resolve_deltas)) if resolve_deltas else 0

    resolved_tp = sum(1 for c in cases if c["status"] == "resolved")
    resolved_fp = sum(1 for c in cases if c["status"] == "false_positive")
    closed_total = resolved_tp + resolved_fp
    tp_rate_pct = round((resolved_tp / closed_total) * 100, 1) if closed_total > 0 else 100.0

    tech_counter: Counter[str] = Counter()
    tech_names: dict[str, str] = {}
    for c in cases:
        for t in c.get("mitre_techniques") or []:
            if isinstance(t, dict) and t.get("id"):
                tid = str(t["id"])
                tech_counter[tid] += 1
                tech_names[tid] = str(t.get("name") or tid)

    top_mitre = [
        {"id": tid, "name": tech_names.get(tid, tid), "count": cnt}
        for tid, cnt in tech_counter.most_common(6)
    ]

    return {
        "total_cases": len(cases),
        "open_cases": len(open_cases),
        "critical_open": crit_open,
        "high_open": high_open,
        "mttd_sec": mttd_sec,
        "mttr_sec": mttr_sec,
        "resolved_true_positive": resolved_tp,
        "resolved_false_positive": resolved_fp,
        "true_positive_rate_pct": tp_rate_pct,
        "top_mitre": top_mitre,
        "siem_events_24h": db.count_siem_events_since(now - 86400),
    }
