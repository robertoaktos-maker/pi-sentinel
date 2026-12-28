"""Interactive bidirectional Telegram bot (strictly locked to operator's chat_id).

Uses lightweight standard-library long polling (zero extra dependencies, ~2 MB RAM).
Works over 4G without opening any router ports or even requiring Tailscale.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from . import db
from .backup_manager import create_backup
from .config import load_settings
from .diagnostics import (
    diagnose_adguard_live,
    diagnose_lan_device_event,
    execute_restart_adguard,
    fmt_ts,
)
from .wol_watcher import send_wol_packet

DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9-]+)+$")


class TelegramInteractiveBot:
    """Long-polling Telegram command & inline-button controller restricted to configured chat_id."""

    def __init__(
        self,
        get_overview_fn: Callable[[], dict[str, Any]],
        run_briefing_fn: Callable[[], dict[str, Any]],
        block_domain_fn: Callable[[str], dict[str, Any]],
        get_lan_probe_fn: Callable[[], dict[str, Any] | None],
        investigate_event_fn: Callable[[int], dict[str, Any]],
        run_speedtest_fn: Callable[[], dict[str, Any]] | None = None,
        start_focus_fn: Callable[..., dict[str, Any]] | None = None,
        cancel_focus_fn: Callable[[], dict[str, Any]] | None = None,
        allow_domain_fn: Callable[[str], dict[str, Any]] | None = None,
        run_repair_fn: Callable[[], dict[str, Any]] | None = None,
        doh_guard_fn: Callable[[bool | None], dict[str, Any]] | None = None,
        scan_lan_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.get_overview = get_overview_fn
        self.run_briefing = run_briefing_fn
        self.block_domain = block_domain_fn
        self.get_lan_probe = get_lan_probe_fn
        self.investigate_event = investigate_event_fn
        self.run_speedtest = run_speedtest_fn
        self.start_focus = start_focus_fn
        self.cancel_focus = cancel_focus_fn
        self.allow_domain = allow_domain_fn
        self.run_repair = run_repair_fn
        self.doh_guard = doh_guard_fn
        self.scan_lan = scan_lan_fn

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._offset: int = 0
        self._configured_token: str = ""
        self.running: bool = False
        self.bot_username: str = ""
        self.commands_handled: int = 0
        self.last_poll_ts: int = 0
        self.last_error: str = ""

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="telegram-bot", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def status(self) -> dict[str, Any]:
        s = load_settings()
        configured = bool((s.get("telegram_bot_token") or "").strip() and (s.get("telegram_chat_id") or "").strip())
        return {
            "enabled": bool(s.get("telegram_bot_interactive", True)),
            "configured": configured,
            "running": self.running,
            "bot_username": self.bot_username,
            "commands_handled": self.commands_handled,
            "last_poll_ts": self.last_poll_ts,
            "last_error": self.last_error,
        }

    def _tg_call(self, token: str, method: str, payload: dict[str, Any] | None = None, timeout: int = 12) -> dict[str, Any]:
        url = f"https://api.telegram.org/bot{token}/{method}"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        else:
            req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    def _reply(self, token: str, chat_id: str, text: str, reply_markup: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text[:4000]}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        try:
            self._tg_call(token, "sendMessage", payload, timeout=10)
        except Exception:
            pass

    def _answer_cb(self, token: str, cb_id: str, text: str) -> None:
        try:
            self._tg_call(token, "answerCallbackQuery", {"callback_query_id": cb_id, "text": text[:180]}, timeout=8)
        except Exception:
            pass

    def _register_commands(self, token: str) -> None:
        try:
            me = self._tg_call(token, "getMe", timeout=8)
            if me.get("ok"):
                self.bot_username = str((me.get("result") or {}).get("username") or "")
            self._tg_call(
                token,
                "setMyCommands",
                {
                    "commands": [
                        {"command": "status", "description": "Resumo atual do Pi, internet e serviços"},
                        {"command": "soc", "description": "Resumo do Centro SOC (Casos, MITRE, SIEM e Audit SHA-256)"},
                        {"command": "rede", "description": "Listar dispositivos na LAN"},
                        {"command": "varrer", "description": "Varredura ativa real da rede LAN agora"},
                        {"command": "reparar", "description": "Rodar Auto-Cura e corrigir problemas agora"},
                        {"command": "antibypass", "description": "Ver ou ligar/desligar proteção DoH/DoT (/antibypass on|off)"},
                        {"command": "liberar_site", "description": "Liberar site bloqueado no AdGuard (/liberar_site site.com)"},
                        {"command": "bloquear", "description": "Bloquear domínio no AdGuard"},
                        {"command": "cameras", "description": "Receber foto ao vivo das câmeras IP"},
                        {"command": "falar", "description": "Falar uma mensagem nas Alexas (/falar texto)"},
                        {"command": "velocidade", "description": "Medir Download/Upload da internet agora"},
                        {"command": "foco", "description": "Bloquear redes sociais por tempo (/foco 60 ou /foco parar)"},
                        {"command": "briefing", "description": "Gerar parecer operacional com Gemini"},
                        {"command": "ligarpc", "description": "Ligar PC via Wake-on-LAN"},
                        {"command": "backup", "description": "Criar backup imediato"},
                        {"command": "ajuda", "description": "Ver comandos disponíveis"},
                    ]
                },
                timeout=8,
            )
        except Exception:
            pass

    def _format_status(self) -> str:
        ov = self.get_overview()
        sys_m = ov.get("system") or {}
        wan = ov.get("wan") or {}
        posture = ov.get("posture") or {}
        counts = ov.get("counts") or {}
        stark = ov.get("stark") or {}
        wd = stark.get("watchdog") or {}
        hp = ov.get("honeypot") or {}
        arp = ov.get("arp_guard") or {}
        iq = ov.get("internet_quality") or {}
        pub = iq.get("public_ip") or {}
        spd = iq.get("latest") or {}

        svcs = stark.get("services") or {}
        svc_ok = sum(1 for v in svcs.values() if v.get("ok"))
        svc_tot = len(svcs)
        pwr = "ALERTA subtensão" if sys_m.get("undervoltage_now") else "Normal"
        pub_txt = f" | IP Público: {pub.get('ip')}" if pub.get("ip") else ""
        spd_txt = (
            f"Velocidade: {spd.get('download_mbps')} Mbps down / {spd.get('upload_mbps')} Mbps up"
            if spd.get("download_mbps") is not None
            else ""
        )

        ah = ov.get("auto_healer") or {}
        lan_on = counts.get("lan_online")
        lan_txt = f"{lan_on} online / {counts.get('lan_devices', 0)} total" if lan_on is not None else f"{counts.get('lan_devices', 0)} dispositivos"
        lines = [
            f"Pi-Sentinel v4.0 — Status ({fmt_ts()})",
            f"Postura: {posture.get('score', '--')}/100 ({posture.get('summary', '')})",
            f"Serviços: {svc_ok}/{svc_tot} operacionais | Auto-Cura: {'Ativa' if ah.get('enabled', True) else 'Pausada'}",
            f"Internet (WAN): {'OK' if wan.get('wan_ok') else 'FALHA'} ({wan.get('wan_ms', '--')} ms) | DNS local: {'OK' if wan.get('dns_ok') else 'FALHA'} ({wan.get('dns_ms', '--')} ms){pub_txt}",
        ]
        if spd_txt:
            lines.append(spd_txt)
        lines.extend([
            f"Rede LAN: {lan_txt} ({counts.get('lan_untrusted', 0)} pendentes) | Alertas abertos: {counts.get('timeline_open', 0)}",
            f"ARP Guard (MITM): {arp.get('status_label', 'ativo')} | Honeypot: portas {','.join(map(str, hp.get('active_ports', [])))} ({hp.get('hits_24h', 0)} disparos 24h)",
            f"Pi 3: RAM {sys_m.get('mem_used_mb', '--')}/{sys_m.get('mem_total_mb', '--')} MB | Temp {sys_m.get('temp_c', '--')} °C | Energia: {pwr}",
            f"Vigia do PC: {'Online (' + str(wd.get('host', '')) + ')' if wd.get('online') else 'Offline'}",
        ])
        return "\n".join(lines)

    def _format_lan(self) -> str:
        from .device_classifier import TYPE_LABELS
        devs = db.list_lan_devices()
        now = int(time.time())
        lines = [f"Rede LAN — {len(devs)} dispositivo(s) registrado(s):"]
        for d in devs[:20]:
            age = now - int(d.get("last_seen") or 0)
            online = "online" if age <= 300 else f"visto há {max(1, age // 60)}m"
            tr = int(d.get("trusted", 0))
            tr_lbl = "Confiável" if tr == 1 else ("Investigar" if tr == -1 else "Pendente")
            dtype_lbl = TYPE_LABELS.get(d.get("device_type") or "", "")
            tag = f"[{dtype_lbl}] " if dtype_lbl and d.get("device_type") != "unknown" else ""
            name = d.get("notes") or d.get("device_model") or d.get("device_brand") or d.get("hostname") or d.get("vendor") or "Sem nome"
            watch = " [Vigia]" if d.get("watch_critical") else ""
            lines.append(f"• {tag}{name}{watch} — {d.get('ip')} ({tr_lbl}, {online})")
        if len(devs) > 20:
            lines.append(f"... +{len(devs) - 20} dispositivos no painel.")
        return "\n".join(lines)

    def _handle_command(self, token: str, chat_id: str, text: str) -> None:
        raw = text.strip()
        if not raw:
            return
        parts = raw.split()
        cmd = parts[0].lower().split("@")[0]
        arg = " ".join(parts[1:]).strip()
        self.commands_handled += 1

        if cmd in ("/start", "/ajuda", "/help"):
            self._reply(
                token,
                chat_id,
                "Pi-Sentinel v10.0 SOC — Comandos disponíveis:\n"
                "/status — Resumo do Pi, internet, DNS, 5V e segurança\n"
                "/soc — Resumo do Centro SOC (Casos, MITRE, SIEM e Audit SHA-256)\n"
                "/rede — Listar dispositivos na LAN (com tipo/marca)\n"
                "/varrer — Varredura ativa real da rede LAN agora\n"
                "/reparar — Rodar Auto-Cura (corrigir erros/serviços)\n"
                "/antibypass [on|off] — Status ou ligar/desligar bloqueio DoH/DoT\n"
                "/liberar_site dominio.com — Liberar site na Whitelist do AdGuard\n"
                "/bloquear dominio.com — Bloquear domínio no AdGuard\n"
                "/cameras — Receber foto ao vivo das câmeras IP\n"
                "/falar texto — Falar uma mensagem nas Alexas\n"
                "/velocidade — Testar Download/Upload da internet\n"
                "/foco 60 — Bloquear redes sociais/vídeos por 60 min (ou /foco parar)\n"
                "/briefing — Gerar briefing operacional com Gemini\n"
                "/ligarpc — Ligar PC via Wake-on-LAN\n"
                "/backup — Criar backup imediato\n\n"
                "Desenvolvido por Roberto Felix Vieira — Pi-Sentinel",
            )
            return

        if cmd in ("/soc", "/casos", "/siem"):
            from . import soc_engine
            try:
                m = soc_engine.compute_soc_metrics()
                chain = db.verify_audit_chain()
                open_cases = db.list_soc_cases(status="open", limit=5)
                top_m = ", ".join(f"{t['id']}({t['count']})" for t in (m.get("top_mitre") or [])[:4]) or "nenhuma"
                lines = [
                    "🛡️ Pi-Sentinel v10.0 — Centro SOC",
                    f"Casos abertos: {m.get('open_cases', 0)} (críticos: {m.get('critical_open', 0)} | altos: {m.get('high_open', 0)})",
                    f"MTTD: {m.get('mttd_sec', 0)}s | MTTR: {m.get('mttr_sec', 0)}s | Taxa VP: {m.get('true_positive_rate_pct', 100)}%",
                    f"Top MITRE: {top_m}",
                    f"SIEM (24h): {m.get('siem_events_24h', 0)} evento(s)",
                    f"Audit SHA-256: {'ÍNTEGRA' if chain.get('ok') else 'ALERTA VIOLADA'} ({chain.get('total', 0)} registros)",
                ]
                if open_cases:
                    lines.append("\nCasos abertos recentes:")
                    for c in open_cases:
                        lines.append(f"• #{c['id']} [{c['risk_score']}/100] {c['entity_id']} — {c['title'][:65]}")
                self._reply(token, chat_id, "\n".join(lines))
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao consultar Centro SOC: {exc}")
            return

        if cmd in ("/reparar", "/autocura"):
            if not self.run_repair:
                self._reply(token, chat_id, "Auto-Cura indisponível.")
                return
            self._reply(token, chat_id, "Executando Auto-Cura e verificação completa do sistema (aguarde ~5s)...")
            try:
                res = self.run_repair()
                summary = res.get("summary") or "Auto-Cura concluída."
                fixed = int(res.get("fixed_count") or 0)
                warns = int(res.get("warnings_count") or 0)
                self._reply(token, chat_id, f"Auto-Cura concluída (corrigidos: {fixed} | avisos: {warns}):\n{summary}")
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao executar Auto-Cura: {exc}")
            return

        if cmd in ("/liberar_site", "/liberar", "/whitelist"):
            if not self.allow_domain:
                self._reply(token, chat_id, "Função de Whitelist indisponível.")
                return
            dom = arg.lower().strip().replace("https://", "").replace("http://", "").split("/")[0]
            if not dom or not DOMAIN_RE.match(dom):
                self._reply(token, chat_id, "Uso correto: /liberar_site exemplo.com")
                return
            try:
                res = self.allow_domain(dom)
                self._reply(token, chat_id, f"Site liberado na Whitelist do AdGuard Home: {dom} (regra {res.get('rule', '')}).")
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao liberar {dom}: {exc}")
            return

        if cmd in ("/antibypass", "/doh"):
            if not self.doh_guard:
                self._reply(token, chat_id, "Controle Anti-Bypass DNS indisponível.")
                return
            sub = arg.lower().strip()
            target_en: bool | None = None
            if sub in ("on", "ativar", "ligar", "1", "sim"):
                target_en = True
            elif sub in ("off", "desativar", "desligar", "0", "nao", "não"):
                target_en = False
            try:
                res = self.doh_guard(target_en)
                en = bool(res.get("enabled"))
                rules_n = res.get("rules_count", 0)
                st_lbl = f"ATIVADA ({rules_n} regras DoH/DoT bloqueadas)" if en else "DESATIVADA"
                hint = "" if target_en is not None else "\nUse /antibypass on ou /antibypass off para alterar."
                self._reply(token, chat_id, f"Proteção Anti-Bypass DNS (DoH/DoT/DoQ): {st_lbl}.{hint}")
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao consultar/alterar Anti-Bypass DNS: {exc}")
            return

        if cmd in ("/varrer", "/scan"):
            if not self.scan_lan:
                self._reply(token, chat_id, "Varredura ativa LAN indisponível.")
                return
            self._reply(token, chat_id, "Executando varredura ativa completa da rede LAN (aguarde ~5s)...")
            try:
                res = self.scan_lan()
                on_n = res.get("online_count", 0)
                tot_n = res.get("count", 0)
                chg = res.get("ip_changes") or []
                chg_txt = f"\nTrocas de IP acompanhadas pelo MAC: {len(chg)}" if chg else ""
                self._reply(token, chat_id, f"Varredura LAN concluída: {on_n} dispositivo(s) online agora ({tot_n} no histórico).{chg_txt}")
            except Exception as exc:
                self._reply(token, chat_id, f"Falha na varredura LAN: {exc}")
            return

        if cmd in ("/cameras", "/camera", "/cam"):
            from .ai_analyst import send_telegram_photo
            from .cameras_manager import capture_snapshot
            cams = [c for c in db.list_cameras() if c.get("enabled")]
            if not cams:
                self._reply(token, chat_id, "Nenhuma câmera ativa cadastrada. Configure na aba Câmeras do painel.")
                return
            self._reply(token, chat_id, f"Capturando imagem de {len(cams)} câmera(s)...")
            for c in cams:
                snap = capture_snapshot(c["id"], force=True)
                if snap.get("ok") and snap.get("jpeg"):
                    send_telegram_photo(snap["jpeg"], caption=f"{c['name']} ({c['ip']}) — {fmt_ts()}")
                else:
                    self._reply(token, chat_id, f"{c['name']} ({c['ip']}): {snap.get('error', 'falha ao capturar')}")
            return

        if cmd in ("/falar", "/alexa"):
            from .alexa_voice import speak_on_alexa
            if not arg:
                self._reply(token, chat_id, "Uso: /falar Atenção, estou chegando em casa.")
                return
            res = speak_on_alexa(arg, is_auto_alert=False)
            if res.get("ok"):
                self._reply(token, chat_id, res.get("message") or "Mensagem enviada para a Alexa.")
            else:
                self._reply(token, chat_id, f"Não foi possível falar na Alexa: {res.get('error')}")
            return

        if cmd == "/velocidade":
            if not self.run_speedtest:
                self._reply(token, chat_id, "Teste de velocidade indisponível.")
                return
            self._reply(token, chat_id, "Executando teste de velocidade no Raspberry Pi (aguarde ~6s)...")
            res = self.run_speedtest()
            if res.get("ok"):
                r = res["result"]
                self._reply(
                    token,
                    chat_id,
                    f"Velocidade medida (Pi 3 Ethernet 100M):\n"
                    f"Download: {r.get('download_mbps')} Mbps\n"
                    f"Upload: {r.get('upload_mbps')} Mbps\n"
                    f"Ping: {r.get('ping_ms')} ms\n"
                    f"IP Público: {r.get('public_ip') or '—'}",
                )
            else:
                self._reply(token, chat_id, f"Falha no teste: {res.get('error')}")
            return

        if cmd == "/foco":
            sub = arg.lower().strip()
            if sub in ("parar", "stop", "cancelar", "off"):
                if self.cancel_focus:
                    res = self.cancel_focus()
                    self._reply(token, chat_id, res.get("message") or "Modo Foco encerrado.")
                return
            mins = 60
            if sub.isdigit():
                mins = max(5, min(720, int(sub)))
            if self.start_focus:
                try:
                    res = self.start_focus(minutes=mins, label=f"Modo Foco ({mins} min)")
                    self._reply(token, chat_id, res.get("message") or f"Modo Foco ativo por {mins} min.")
                except Exception as exc:
                    self._reply(token, chat_id, f"Falha ao iniciar Modo Foco: {exc}")
            return

        if cmd == "/status":
            self._reply(token, chat_id, self._format_status())
            return

        if cmd in ("/rede", "/dispositivos"):
            self._reply(token, chat_id, self._format_lan())
            return

        if cmd == "/briefing":
            self._reply(token, chat_id, "Gerando briefing operacional com Gemini (aguarde ~5s)...")
            res = self.run_briefing()
            if res.get("ok") and res.get("text"):
                self._reply(token, chat_id, f"Briefing Pi-Sentinel ({res.get('model', 'IA')}):\n\n{res['text']}")
            else:
                self._reply(token, chat_id, f"Não foi possível gerar o briefing: {res.get('text', 'erro')}")
            return

        if cmd == "/bloquear":
            dom = arg.lower().strip().lstrip("https://").lstrip("http://").split("/")[0]
            if not dom or not DOMAIN_RE.match(dom):
                self._reply(token, chat_id, "Uso correto: /bloquear exemplo.com")
                return
            try:
                res = self.block_domain(dom)
                self._reply(token, chat_id, f"Domínio bloqueado no AdGuard Home: {dom} (regra {res.get('rule', '')}).")
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao bloquear {dom}: {exc}")
            return

        if cmd == "/ligarpc":
            s = load_settings()
            mac = arg if arg else (s.get("wol_default_mac") or "").strip()
            name = (s.get("wol_default_name") or "PC").strip()
            if not mac:
                self._reply(token, chat_id, "Nenhum MAC padrão configurado. Defina em Configurações ou use: /ligarpc aa:bb:cc:dd:ee:ff")
                return
            try:
                res = send_wol_packet(mac)
                if res.get("ok"):
                    self._reply(token, chat_id, f"Wake-on-LAN enviado para {name} ({res['mac']}).")
                else:
                    self._reply(token, chat_id, f"Falha no Wake-on-LAN: {res.get('error')}")
            except ValueError as exc:
                self._reply(token, chat_id, str(exc))
            return

        if cmd == "/backup":
            try:
                res = create_backup()
                self._reply(
                    token,
                    chat_id,
                    f"Backup concluído em {res.get('location')}:\n"
                    f"Arquivo: {res.get('filename')} ({res.get('size_kb')} KB)\n"
                    f"Conteúdo: {', '.join(res.get('included') or [])}",
                )
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao executar backup: {exc}")
            return

        self._reply(token, chat_id, "Comando não reconhecido. Envie /ajuda para ver os comandos disponíveis.")

    def _handle_callback(self, token: str, chat_id: str, cb: dict[str, Any]) -> None:
        cb_id = str(cb.get("id") or "")
        data = str(cb.get("data") or "").strip()
        self.commands_handled += 1

        if data.startswith("trust:"):
            mac = data.split(":", 1)[1].lower().strip()
            db.set_lan_device_trust(mac, 1)
            db.resolve_timeline_by_entity("lan_device", mac, "resolved")
            db.acknowledge_alerts_by_source(f"lan_new_{mac}")
            self._answer_cb(token, cb_id, "Aparelho reconhecido.")
            self._reply(token, chat_id, f"Dispositivo {mac} marcado como reconhecido e confiável.")
            return

        if data.startswith("inv_mac:"):
            mac = data.split(":", 1)[1].lower().strip()
            db.set_lan_device_trust(mac, -1)
            db.resolve_timeline_by_entity("lan_device", mac, "investigating")
            dev = db.get_lan_device(mac) or {}
            self._answer_cb(token, cb_id, "Marcado para investigação.")
            self._reply(
                token,
                chat_id,
                f"Dispositivo mantido em investigação:\n"
                f"IP: {dev.get('ip', '--')} | MAC: {mac}\n"
                f"Fabricante: {dev.get('vendor') or 'Desconhecido'} | DHCP: {dev.get('hostname') or 'Não informado'}\n"
                f"Primeira vista: {fmt_ts(dev.get('first_seen'))} | Última: {fmt_ts(dev.get('last_seen'))}",
            )
            return

        if data == "diag_ag":
            self._answer_cb(token, cb_id, "Diagnosticando AdGuard...")
            diag = diagnose_adguard_live(lan_probe=self.get_lan_probe())
            self._reply(
                token,
                chat_id,
                f"Diagnóstico AdGuard / DNS:\n"
                f"Achado: {diag.get('finding')}\n"
                f"Situação: {diag.get('situation')}\n"
                f"Última verificação: {diag.get('last_verification')}\n"
                f"Próxima ação: {diag.get('next_action')}",
            )
            return

        if data == "ask_ag":
            self._answer_cb(token, cb_id, "Confirmação necessária.")
            self._reply(
                token,
                chat_id,
                "Reiniciar o AdGuard Home interrompe brevemente o DNS (2-5s). Confirma o reinício agora?",
                reply_markup={
                    "inline_keyboard": [
                        [{"text": "Confirmar reinício do AdGuard", "callback_data": "confirm_ag"}]
                    ]
                },
            )
            return

        if data == "confirm_ag":
            self._answer_cb(token, cb_id, "Reiniciando AdGuard...")
            res = execute_restart_adguard(confirmed=True, lan_probe=self.get_lan_probe())
            self._reply(
                token,
                chat_id,
                f"Resultado do reinício do AdGuard:\n{res.get('summary') or res.get('error') or 'Concluído.'}",
            )
            return

        if data.startswith("inv_ev:"):
            try:
                ev_id = int(data.split(":", 1)[1])
                self._answer_cb(token, cb_id, "Executando diagnóstico...")
                res = self.investigate_event(ev_id)
                diag = res.get("diagnosis") or {}
                self._reply(
                    token,
                    chat_id,
                    f"Diagnóstico do evento #{ev_id}:\n"
                    f"Achado: {diag.get('finding', '--')}\n"
                    f"Próxima ação: {diag.get('next_action', '--')}\n"
                    f"Última verificação: {diag.get('last_verification', '--')}",
                )
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao investigar evento: {exc}")
            return

        if data.startswith("res_ev:"):
            try:
                ev_id = int(data.split(":", 1)[1])
                db.update_timeline_status(ev_id, "resolved")
                self._answer_cb(token, cb_id, "Evento resolvido.")
                self._reply(token, chat_id, f"Evento #{ev_id} marcado como resolvido.")
            except Exception as exc:
                self._reply(token, chat_id, f"Falha ao resolver evento: {exc}")
            return

        if data == "cmd_status":
            self._answer_cb(token, cb_id, "Atualizando status...")
            self._reply(token, chat_id, self._format_status())
            return

        self._answer_cb(token, cb_id, "Ação concluída.")

    def _loop(self) -> None:
        time.sleep(3)
        while not self._stop.is_set():
            s = load_settings()
            token = (s.get("telegram_bot_token") or "").strip()
            allowed_chat = str(s.get("telegram_chat_id") or "").strip()
            enabled = bool(s.get("telegram_bot_interactive", True))

            if not enabled or not token or not allowed_chat:
                self.running = False
                self._stop.wait(10)
                continue

            if token != self._configured_token:
                self._configured_token = token
                self._offset = 0
                self._register_commands(token)

            self.running = True
            try:
                resp = self._tg_call(
                    token,
                    "getUpdates",
                    {
                        "offset": self._offset,
                        "timeout": 20,
                        "allowed_updates": ["message", "callback_query"],
                    },
                    timeout=28,
                )
                self.last_poll_ts = int(time.time())
                self.last_error = ""
                if resp.get("ok"):
                    for upd in resp.get("result") or []:
                        uid = int(upd.get("update_id", 0))
                        if uid >= self._offset:
                            self._offset = uid + 1

                        msg = upd.get("message")
                        if msg:
                            cid = str((msg.get("chat") or {}).get("id") or "")
                            if cid == allowed_chat and msg.get("text"):
                                self._handle_command(token, allowed_chat, msg["text"])

                        cb = upd.get("callback_query")
                        if cb:
                            cid = str(((cb.get("message") or {}).get("chat") or {}).get("id") or "")
                            if cid == allowed_chat:
                                self._handle_callback(token, allowed_chat, cb)
            except urllib.error.HTTPError as exc:
                self.last_error = f"HTTP {exc.code}"
                self._stop.wait(10)
            except Exception as exc:
                self.last_error = str(exc)[:120]
                self._stop.wait(5)
