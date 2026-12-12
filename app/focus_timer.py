"""Timed Focus Mode for AdGuard Home blocked services (auto-restores when timer expires)."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any, Callable

from . import db
from .ai_analyst import send_telegram_text
from .diagnostics import fmt_ts

DEFAULT_FOCUS_SERVICES = ["youtube", "tiktok", "instagram", "facebook", "roblox", "twitch"]


class AdGuardFocusManager:
    """Persists & enforces timed AdGuard Home service blocks with automatic unblocking."""

    def __init__(self, get_adguard_client_fn: Callable[[], Any]) -> None:
        self.get_client = get_adguard_client_fn
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="adguard-focus-timer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        now = int(time.time())
        timers = db.list_active_focus_timers()
        enriched: list[dict[str, Any]] = []
        for t in timers:
            rem = max(0, int(t["expires_at"]) - now)
            enriched.append({
                **t,
                "remaining_sec": rem,
                "remaining_min": max(1, (rem + 59) // 60) if rem > 0 else 0,
                "expires_label": datetime.fromtimestamp(t["expires_at"]).strftime("%H:%M"),
            })
        return {
            "active": bool(enriched),
            "timers": enriched,
            "default_services": DEFAULT_FOCUS_SERVICES,
        }

    def start_focus(
        self,
        service_ids: list[str] | None = None,
        minutes: int = 60,
        label: str = "Modo Foco",
    ) -> dict[str, Any]:
        minutes = max(5, min(720, int(minutes)))
        wanted = sorted({s.strip().lower() for s in (service_ids or DEFAULT_FOCUS_SERVICES) if s.strip()})
        if not wanted:
            return {"ok": False, "error": "Selecione pelo menos um serviço para bloquear."}

        with self._lock:
            cli = self.get_client()
            cur = cli.get_blocked_services()
            cur_ids = set(cur.get("ids") or [])
            added = sorted(set(wanted) - cur_ids)
            merged = sorted(cur_ids | set(wanted))
            cli.set_blocked_services(merged, schedule=cur.get("schedule"))

            expires_at = int(time.time()) + minutes * 60
            timer = db.create_focus_timer(
                label=label or f"Modo Foco ({minutes} min)",
                service_ids=wanted,
                added_ids=added,
                expires_at=expires_at,
            )

        exp_hhmm = datetime.fromtimestamp(expires_at).strftime("%H:%M")
        db.add_timeline_event(
            kind="dns_block",
            severity="info",
            title=f"Modo Foco ativado por {minutes} min (até {exp_hhmm})",
            question=f"Serviços bloqueados temporariamente no AdGuard: {', '.join(wanted)}.",
            evidence={
                "servicos": ", ".join(wanted),
                "duracao_min": minutes,
                "encerra_as": exp_hhmm,
            },
            entity_type="dns_focus",
            entity_id=str(timer["id"]),
            status="resolved",
            source_id=f"focus_start_{timer['id']}",
            dedupe_seconds=5,
            sensor="adguard_focus_timer",
            category="disponibilidade",
            confidence="confirmado",
            impact=f"{len(wanted)} serviço(s) pausados até {exp_hhmm}.",
            situation="resolvido",
        )
        return {
            "ok": True,
            "timer": {
                **timer,
                "remaining_sec": minutes * 60,
                "remaining_min": minutes,
                "expires_label": exp_hhmm,
            },
            "blocked_ids": merged,
            "message": f"Modo Foco ativo até {exp_hhmm} ({', '.join(wanted)}).",
        }

    def _release_timers(self, to_release: list[dict[str, Any]], reason: str) -> dict[str, Any]:
        if not to_release:
            return {"ok": True, "released": 0, "message": "Nenhum temporizador ativo."}
        with self._lock:
            release_ids_set = {t["id"] for t in to_release}
            for t in to_release:
                db.deactivate_focus_timer(t["id"])
            # Keep any service still covered by another remaining active timer
            still_active = db.list_active_focus_timers()
            protected_by_other: set[str] = set()
            for st in still_active:
                if st["id"] not in release_ids_set:
                    protected_by_other.update(st.get("service_ids") or [])

            to_unblock: set[str] = set()
            for t in to_release:
                for sid in t.get("added_ids") or t.get("service_ids") or []:
                    if sid not in protected_by_other:
                        to_unblock.add(sid)

            final_ids: list[str] = []
            try:
                cli = self.get_client()
                cur = cli.get_blocked_services()
                cur_ids = set(cur.get("ids") or [])
                final_ids = sorted(cur_ids - to_unblock)
                cli.set_blocked_services(final_ids, schedule=cur.get("schedule"))
            except Exception:
                pass

        unblocked_list = sorted(to_unblock)
        if unblocked_list:
            msg = f"Pi-Sentinel — Modo Foco encerrado ({reason}) às {fmt_ts()}. Serviços liberados: {', '.join(unblocked_list)}."
            db.add_timeline_event(
                kind="dns_block",
                severity="ok",
                title=f"Modo Foco encerrado ({reason})",
                question=f"Serviços liberados no AdGuard: {', '.join(unblocked_list)}.",
                evidence={"liberados": ", ".join(unblocked_list), "motivo": reason},
                entity_type="dns_focus",
                entity_id="focus",
                status="resolved",
                source_id=f"focus_end_{int(time.time())}",
                dedupe_seconds=5,
                sensor="adguard_focus_timer",
                category="disponibilidade",
                confidence="confirmado",
                impact="Serviços restaurados automaticamente no AdGuard Home.",
                situation="resolvido",
            )
            if reason == "tempo concluído":
                threading.Thread(target=lambda: send_telegram_text(msg), daemon=True).start()

        return {
            "ok": True,
            "released": len(to_release),
            "unblocked": unblocked_list,
            "blocked_ids": final_ids,
            "message": f"Modo Foco encerrado. Liberados: {', '.join(unblocked_list) if unblocked_list else 'nenhum novo bloqueio'}.",
        }

    def cancel_all(self) -> dict[str, Any]:
        return self._release_timers(db.list_active_focus_timers(), reason="cancelado pelo operador")

    def _loop(self) -> None:
        time.sleep(6)
        while not self._stop.is_set():
            try:
                now = int(time.time())
                expired = [t for t in db.list_active_focus_timers() if int(t["expires_at"]) <= now]
                if expired:
                    self._release_timers(expired, reason="tempo concluído")
            except Exception:
                pass
            self._stop.wait(15)
