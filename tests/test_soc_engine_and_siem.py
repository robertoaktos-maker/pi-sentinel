"""Automated tests for Pi-Sentinel SOC Engine (MITRE ATT&CK, Correlation, KPIs) & SIEM Collector.

Runs using Python's built-in unittest (zero external dependencies):
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from app import ai_actions, config, db, siem_collector, soc_engine


class SocEngineAndSiemTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self._orig_paths = (
            config.BASE_DIR,
            config.DATA_DIR,
            config.SETTINGS_FILE,
            config.DB_FILE,
            db.DB_FILE,
            soc_engine.CUSTOM_RULES_FILE,
        )
        config.BASE_DIR = base
        config.DATA_DIR = base / "data"
        config.SETTINGS_FILE = config.DATA_DIR / "settings.json"
        config.DB_FILE = config.DATA_DIR / "sentinel.db"
        db.DB_FILE = config.DB_FILE
        soc_engine.CUSTOM_RULES_FILE = config.DATA_DIR / "soc_rules.json"
        db.init_db()

    def tearDown(self) -> None:
        (
            config.BASE_DIR,
            config.DATA_DIR,
            config.SETTINGS_FILE,
            config.DB_FILE,
            db.DB_FILE,
            soc_engine.CUSTOM_RULES_FILE,
        ) = self._orig_paths
        self._tmp.cleanup()

    def test_mitre_attack_classification(self) -> None:
        self.assertEqual(soc_engine.classify_mitre("honeypot")["id"], "T1046")
        self.assertEqual(soc_engine.classify_mitre("arp_spoof")["id"], "T1557.002")
        self.assertEqual(soc_engine.classify_mitre("wifi_deauth")["id"], "T1498")
        self.assertEqual(soc_engine.classify_mitre("dns_threat")["id"], "T1071.004")
        self.assertEqual(soc_engine.classify_mitre("win_4720")["id"], "T1136.001")
        self.assertEqual(soc_engine.classify_mitre("unknown", title="Suspeita de Evil Twin")["id"], "T1557")

    def test_multi_sensor_correlation_escalates_into_single_case(self) -> None:
        now = int(time.time())
        c1 = soc_engine.ingest_security_signal(
            kind="lan_new_device",
            sensor="lan_watcher",
            title="Novo dispositivo desconhecido",
            entity_id="aa:bb:cc:dd:ee:ff",
            severity="warn",
            ts=now,
        )
        self.assertEqual(c1["event_count"], 1)
        self.assertEqual(c1["severity"], "warn")
        self.assertLess(c1["risk_score"], 50)

        # Second sensor fires on same MAC -> correlates into same case and escalates!
        c2 = soc_engine.ingest_security_signal(
            kind="honeypot",
            sensor="lan_honeypot",
            title="Conexão na porta isca 2222",
            entity_id="AA:BB:CC:DD:EE:FF",
            severity="critical",
            ts=now + 10,
        )
        self.assertEqual(c2["id"], c1["id"])
        self.assertEqual(c2["event_count"], 2)
        self.assertEqual(c2["severity"], "critical")
        self.assertGreaterEqual(c2["risk_score"], 80)
        self.assertEqual(sorted(c2["sensors"]), ["lan_honeypot", "lan_watcher"])

        # Third sensor (DNS malware) adds C2 tactic to the same case
        c3 = soc_engine.ingest_security_signal(
            kind="dns_threat",
            sensor="adguard_dns",
            title="Domínio C2 bloqueado",
            entity_id="aa:bb:cc:dd:ee:ff",
            severity="high",
            ts=now + 20,
        )
        self.assertEqual(c3["id"], c1["id"])
        self.assertEqual(c3["event_count"], 3)
        tech_ids = {t["id"] for t in c3["mitre_techniques"]}
        self.assertEqual(tech_ids, {"T1200", "T1046", "T1071.004"})

        full = db.get_soc_case(c1["id"])
        self.assertIsNotNone(full)
        self.assertEqual(len(full["events"]), 3)

    def test_case_lifecycle_and_soc_kpis_mttd_mttr(self) -> None:
        base_ts = int(time.time()) - 120
        c1 = soc_engine.ingest_security_signal(
            kind="ssh_bruteforce",
            sensor="ssh_journal_guard",
            title="Força bruta SSH",
            entity_id="192.168.0.88",
            severity="critical",
            ts=base_ts,
        )
        c2 = soc_engine.ingest_security_signal(
            kind="vuln_critical",
            sensor="vuln_auditor",
            title="Porta ADB 5555 aberta",
            entity_id="192.168.0.99",
            severity="high",
            ts=base_ts,
        )

        db.update_soc_case_status(c1["id"], status="triaging", assignee="analista1", notes="Investigando origem")
        db.update_soc_case_status(c1["id"], status="resolved", notes="IP bloqueado")
        db.update_soc_case_status(c2["id"], status="false_positive", assignee="analista1", notes="Dispositivo de teste")

        metrics = soc_engine.compute_soc_metrics()
        self.assertEqual(metrics["total_cases"], 2)
        self.assertEqual(metrics["open_cases"], 0)
        self.assertEqual(metrics["resolved_true_positive"], 1)
        self.assertEqual(metrics["resolved_false_positive"], 1)
        self.assertEqual(metrics["true_positive_rate_pct"], 50.0)
        self.assertGreaterEqual(metrics["mttd_sec"], 100)
        self.assertGreaterEqual(metrics["mttr_sec"], 100)
        self.assertTrue(any(t["id"] == "T1110" for t in metrics["top_mitre"]))

    def test_syslog_rfc3164_and_rfc5424_parsing_and_correlation(self) -> None:
        pkt3164 = "<38>Dec 26 13:00:00 mikrotik sshd[42]: Failed password for invalid user root from 192.168.0.77"
        res1 = siem_collector.ingest_syslog_message(pkt3164, source_ip="192.168.0.1")
        self.assertEqual(res1["event"]["source_host"], "mikrotik")
        self.assertEqual(res1["event"]["mitre_id"], "T1110")
        self.assertIsNotNone(res1["case"])

        pkt5424 = "<34>1 2026-12-26T13:01:00Z srv-linux sudo 99 - - user bob is NOT in sudoers"
        res2 = siem_collector.ingest_syslog_message(pkt5424, source_ip="192.168.0.20")
        self.assertEqual(res2["event"]["source_host"], "srv-linux")
        self.assertEqual(res2["event"]["mitre_id"], "T1548")
        self.assertEqual(res2["event"]["severity"], "critical")
        self.assertIsNotNone(res2["case"])

    def test_windows_endpoint_edr_ingest_and_cef_jsonl_export(self) -> None:
        res = siem_collector.ingest_endpoint_events(
            host_name="PC-Gigabit",
            source_ip="192.168.0.55",
            events=[
                {"event_id": "4625", "channel": "Security", "message": "An account failed to log on (admin)"},
                {"event_id": "4720", "channel": "Security", "message": "A user account was created (backdoor)"},
                {"event_id": "7045", "channel": "System", "message": "A service was installed in the system (evilsvc)"},
            ],
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ingested"], 3)
        self.assertEqual(len(res["cases_touched"]), 1)

        case = db.get_soc_case(res["cases_touched"][0])
        self.assertIsNotNone(case)
        self.assertEqual(case["severity"], "critical")
        tids = {t["id"] for t in case["mitre_techniques"]}
        self.assertEqual(tids, {"T1110", "T1136.001", "T1543.003"})

        # Verify CEF and JSONL export formats
        evts = db.list_siem_events(limit=10)
        cef_body, cef_mime = siem_collector.format_siem_export(evts, fmt="cef")
        self.assertIn("text/plain", cef_mime)
        self.assertTrue(cef_body.startswith("CEF:0|Pi-Sentinel|HomeLabSOC|10.0|"))
        self.assertIn("cs1Label=MITRE_ATTACK", cef_body)

        jsonl_body, jsonl_mime = siem_collector.format_siem_export(evts, fmt="jsonl")
        self.assertIn("application/x-ndjson", jsonl_mime)
        parsed_lines = [json.loads(line) for line in jsonl_body.strip().splitlines()]
        self.assertEqual(len(parsed_lines), 3)

    def test_ai_actions_soc_intents_and_audit_execution(self) -> None:
        p1 = ai_actions._fast_parse_command("varredura soc")
        self.assertEqual(p1["actions"][0]["action"], "soc_security_sweep")
        p2 = ai_actions._fast_parse_command("analisar caso 4")
        self.assertEqual(p2["actions"][0], {"action": "analyze_soc_case", "params": {"case_id": 4}})
        p3 = ai_actions._fast_parse_command("conter caso 2")
        self.assertEqual(p3["actions"][0], {"action": "contain_soc_case", "params": {"case_id": 2}})
        p4 = ai_actions._fast_parse_command("verificar auditoria")
        self.assertEqual(p4["actions"][0]["action"], "verify_audit_integrity")
        p5 = ai_actions._fast_parse_command("analisar siem")
        self.assertEqual(p5["actions"][0]["action"], "analyze_siem_threats")
        p6 = ai_actions._fast_parse_command("checar arp e honeypot")
        self.assertEqual(p6["actions"][0]["action"], "check_arp_and_honeypot")

        db.add_audit_log("auth.login", actor="vision", role="admin", ip="192.168.0.48", target="vision")
        dummy_ctx = {
            "quarantine_manager": None,
            "lan_watcher": None,
            "vuln_auditor": None,
            "internet_quality": None,
            "focus_manager": None,
        }
        res = ai_actions.execute_ai_command("verificar auditoria", dummy_ctx, requester_ip="192.168.0.48")
        self.assertTrue(res["ok"])
        self.assertEqual(res["results"][0]["action"], "verify_audit_integrity")
        self.assertTrue(res["results"][0]["data"]["chain"]["ok"])

        # Test outage cleanup via AI action
        db.add_alert("SISTEMA", "high", "Raspberry Pi reiniciou às 10h00 — possível queda de energia")
        db.add_pi_health_sample(temp_c=55.0, ram_used_mb=300, ram_total_mb=904, load_1m=0.5, throttled_hex="0x50005", undervoltage_now=True, throttled_now=True)
        res_clr = ai_actions.execute_ai_command("apagar erros de queda", dummy_ctx, requester_ip="192.168.0.48")
        self.assertTrue(res_clr["ok"])
        self.assertEqual(res_clr["results"][0]["action"], "clear_outages")
        self.assertGreaterEqual(res_clr["results"][0]["data"]["alerts_deleted"], 1)
        self.assertGreaterEqual(res_clr["results"][0]["data"]["power_samples_deleted"], 1)

    def test_syslog_udp_anti_dos_rate_limiter(self) -> None:
        rx = siem_collector.SyslogUdpReceiver()
        rx.max_pps_per_ip = 5
        allowed = [rx.allow_packet("192.168.0.77", now_sec=1000) for _ in range(10)]
        self.assertEqual(sum(allowed), 5)
        self.assertEqual(rx.dropped_rate_limit, 5)
        # Next second resets bucket cleanly
        self.assertTrue(rx.allow_packet("192.168.0.77", now_sec=1001))


if __name__ == "__main__":
    unittest.main()
