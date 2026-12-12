"""Printable / PDF-ready technical network audit report generator for Pi-Sentinel."""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any

from . import db
from .diagnostics import fmt_ts


def _e(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _badge(label: str, kind: str = "neutral") -> str:
    return f'<span class="badge b-{kind}">{_e(label)}</span>'


def build_printable_report_html(
    overview: dict[str, Any],
    sla24: dict[str, Any],
    sla7d: dict[str, Any],
    internet_quality: dict[str, Any],
) -> str:
    now_str = datetime.now().strftime("%d/%m/%Y às %H:%M")
    sys_m = overview.get("system") or {}
    posture = overview.get("posture") or {}
    stark = overview.get("stark") or {}
    svcs = stark.get("services") or {}
    arp = overview.get("arp_guard") or {}
    hp = overview.get("honeypot") or {}
    pub = internet_quality.get("public_ip") or {}
    speed = internet_quality.get("latest") or {}
    ai_sum = stark.get("ai_summary") or {}

    devices = db.list_lan_devices()
    events = db.list_timeline_events(limit=25)
    wifi_inv = db.list_wifi_inventory()
    aps = db.list_wifi_aps(recent_seconds=3600)

    svc_ok = sum(1 for v in svcs.values() if v.get("ok"))
    svc_tot = len(svcs)

    dl_txt = f"{speed.get('download_mbps')} Mbps" if speed.get("download_mbps") is not None else "Ainda não medido"
    ul_txt = f"{speed.get('upload_mbps')} Mbps" if speed.get("upload_mbps") is not None else "--"
    ping_txt = f"{speed.get('ping_ms')} ms" if speed.get("ping_ms") is not None else "--"

    sla24_txt = f"WAN {sla24.get('wan_uptime_pct', '--')}% · DNS {sla24.get('dns_uptime_pct', '--')}% · Média {sla24.get('avg_wan_ms', '--')} ms ({sla24.get('outage_count', 0)} quedas)"
    sla7d_txt = f"WAN {sla7d.get('wan_uptime_pct', '--')}% · DNS {sla7d.get('dns_uptime_pct', '--')}% · P95 {sla7d.get('p95_wan_ms', '--')} ms ({sla7d.get('outage_count', 0)} quedas)"

    # Checklist rows
    chk_rows = "".join(
        f"<tr><td>{_badge('Atendido', 'ok') if c.get('ok') else _badge('Pendente', 'warn')}</td><td>{_e(c.get('label'))}</td></tr>"
        for c in (posture.get("checklist") or [])
    )

    # LAN rows
    from .device_classifier import TYPE_LABELS
    lan_rows = ""
    for d in devices:
        tr = int(d.get("trusted", 0))
        tr_b = _badge("Confiável", "ok") if tr == 1 else (_badge("Investigar", "crit") if tr == -1 else _badge("Pendente", "warn"))
        watch_b = " " + _badge("Vigiado", "primary") if d.get("watch_critical") else ""
        name = d.get("notes") or d.get("device_model") or d.get("hostname") or f"Dispositivo {d.get('ip')}"
        dtype_lbl = TYPE_LABELS.get(d.get("device_type") or "unknown", "Não classificado")
        brand_lbl = d.get("device_brand") or d.get("vendor") or "—"
        lan_rows += (
            f"<tr>"
            f"<td><strong>{_e(name)}</strong>{watch_b}<div class='sub'>{_e(brand_lbl)}</div></td>"
            f"<td>{_badge(dtype_lbl, 'neutral')}</td>"
            f"<td class='mono'>{_e(d.get('ip'))}</td>"
            f"<td class='mono'>{_e(d.get('mac'))}</td>"
            f"<td>{tr_b}</td>"
            f"</tr>"
        )

    # Events rows
    cat_map = {"disponibilidade": "Disponibilidade", "seguranca": "Segurança", "inventario": "Inventário"}
    conf_map = {"observado": "Observado", "suspeito": "Suspeito", "confirmado": "Confirmado"}
    sit_map = {"em_analise": "Em análise", "em_correcao": "Em correção", "resolvido": "Resolvido", "inconclusivo": "Inconclusivo"}
    ev_rows = ""
    for e in events[:20]:
        sev = e.get("severity", "info")
        sev_kind = "crit" if sev == "critical" else ("warn" if sev in ("high", "medium") else "ok")
        ev_rows += (
            f"<tr>"
            f"<td class='mono nowrap'>{_e(fmt_ts(e.get('ts')))}</td>"
            f"<td><strong>{_e(e.get('title'))}</strong><div class='sub'>{_e(e.get('question') or '')}</div></td>"
            f"<td>{_e(cat_map.get(e.get('category', ''), e.get('category', '')))}</td>"
            f"<td>{_e(conf_map.get(e.get('confidence', ''), e.get('confidence', '')))}</td>"
            f"<td>{_badge(sit_map.get(e.get('situation', ''), e.get('situation', '')), sev_kind)}</td>"
            f"</tr>"
        )

    # Wi-Fi inventory rows
    inv_rows = "".join(
        f"<tr><td><strong>{_e(i.get('ssid'))}</strong></td><td class='mono'>{_e(i.get('bssid'))}</td>"
        f"<td>{_e(i.get('ap_name') or i.get('ap_role'))}</td><td>{_e(i.get('band'))}</td><td>{_e(i.get('expected_security'))}</td></tr>"
        for i in wifi_inv
    ) or "<tr><td colspan='5' class='sub'>Nenhum BSSID cadastrado no inventário.</td></tr>"

    ai_block = ""
    if ai_sum.get("text"):
        ai_html = _e(ai_sum["text"]).replace("\n", "<br/>")
        ai_block = f"""
        <section class="card">
          <div class="ai-head">
            <img src="/static/agent-avatar.jpg" alt="Agente Pi-Sentinel" class="avatar" />
            <div>
              <h2>Parecer do Analista IA ({_e(ai_sum.get('model') or 'Gemini')})</h2>
              <div class="sub">Gerado em {_e(fmt_ts(ai_sum.get('ts')))}</div>
            </div>
          </div>
          <div class="ai-text">{ai_html}</div>
        </section>
        """

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Relatório Técnico — Pi-Sentinel</title>
  <link rel="icon" type="image/png" href="/static/favicon.png" />
  <style>
    @font-face {{
      font-family: "Manrope";
      font-weight: 400 700;
      src: url("/static/fonts/manrope-latin-400-700.woff2") format("woff2");
    }}
    @font-face {{
      font-family: "IBM Plex Mono";
      font-weight: 400;
      src: url("/static/fonts/ibm-plex-mono-latin-400.woff2") format("woff2");
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: "Manrope", Arial, sans-serif;
      background: #F5F8FF;
      color: #18233A;
      font-size: 13px;
      line-height: 1.5;
      padding: 20px;
    }}
    .mono {{ font-family: "IBM Plex Mono", monospace; font-size: 12px; }}
    .nowrap {{ white-space: nowrap; }}
    .sub {{ color: #52617A; font-size: 12px; }}
    .page {{
      max-width: 960px;
      margin: 0 auto;
      background: #FFFFFF;
      border: 1px solid #DCE4F0;
      border-radius: 8px;
      padding: 28px 32px;
    }}
    .toolbar {{
      max-width: 960px;
      margin: 0 auto 14px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
    }}
    .btn {{
      display: inline-block;
      padding: 8px 14px;
      border-radius: 6px;
      border: 1px solid #DCE4F0;
      background: #FFFFFF;
      color: #18233A;
      font-weight: 600;
      font-size: 13px;
      text-decoration: none;
      cursor: pointer;
    }}
    .btn-primary {{ background: #2454E6; border-color: #2454E6; color: #FFFFFF; }}
    .rep-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      padding-bottom: 18px;
      border-bottom: 2px solid #DCE4F0;
      margin-bottom: 20px;
      flex-wrap: wrap;
    }}
    .rep-logo {{ height: 34px; width: auto; display: block; margin-bottom: 6px; }}
    h1 {{ font-size: 20px; font-weight: 700; color: #18233A; }}
    h2 {{ font-size: 15px; font-weight: 700; color: #18233A; margin-bottom: 10px; }}
    .meta-right {{ text-align: right; font-size: 12px; color: #52617A; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin-bottom: 18px;
    }}
    .kpi {{
      border: 1px solid #DCE4F0;
      border-radius: 6px;
      padding: 10px 12px;
      background: #F8FAFE;
    }}
    .kpi .k {{ font-size: 11px; color: #52617A; font-weight: 600; text-transform: uppercase; }}
    .kpi .v {{ font-size: 18px; font-weight: 700; color: #18233A; margin-top: 2px; }}
    .card {{
      border: 1px solid #DCE4F0;
      border-radius: 6px;
      padding: 14px 16px;
      margin-bottom: 16px;
      break-inside: avoid;
    }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{
      text-align: left;
      padding: 7px 8px;
      border-bottom: 1px solid #DCE4F0;
      vertical-align: top;
    }}
    th {{ font-size: 11px; text-transform: uppercase; color: #52617A; font-weight: 600; background: #F8FAFE; }}
    tr:last-child td {{ border-bottom: none; }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
    }}
    .b-ok {{ background: #E7F5EE; color: #17664A; }}
    .b-warn {{ background: #FFF4DC; color: #8A5100; }}
    .b-crit {{ background: #FDECEF; color: #A62936; }}
    .b-primary {{ background: #E7EEFF; color: #2454E6; }}
    .b-neutral {{ background: #EEF3FA; color: #52617A; }}
    .ai-head {{ display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }}
    .avatar {{ width: 44px; height: 44px; border-radius: 8px; object-fit: cover; border: 1px solid #DCE4F0; }}
    .ai-text {{ font-size: 13px; color: #18233A; }}
    .rep-footer {{
      margin-top: 22px;
      padding-top: 14px;
      border-top: 1px solid #DCE4F0;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      font-size: 12px;
      color: #52617A;
    }}
    @media print {{
      @page {{ size: A4; margin: 12mm; }}
      body {{ background: #FFFFFF; padding: 0; }}
      .no-print {{ display: none !important; }}
      .page {{ border: none; padding: 0; max-width: 100%; }}
    }}
  </style>
</head>
<body>
  <div class="toolbar no-print">
    <a class="btn" href="/">← Voltar ao painel</a>
    <button class="btn btn-primary" type="button" onclick="window.print()">Salvar PDF / Imprimir</button>
  </div>

  <main class="page">
    <header class="rep-header">
      <div>
        <img class="rep-logo" src="/static/logo.png" alt="Pi-Sentinel" />
        <h1>Relatório Técnico de Monitoramento e Segurança de Rede</h1>
        <div class="sub">Sentinela de Rede Local • Raspberry Pi 3 ({_e(sys_m.get('ip', '192.168.0.100'))})</div>
      </div>
      <div class="meta-right">
        <div><strong>Emitido em:</strong> {_e(now_str)}</div>
        <div><strong>IP Público:</strong> <span class="mono">{_e(pub.get('ip') or '—')}</span> ({_e(pub.get('isp') or 'Operadora')})</div>
        <div><strong>Responsável técnico:</strong> Roberto Felix Vieira</div>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="k">Score de Postura</div>
        <div class="v">{_e(posture.get('score', '--'))}/100</div>
        <div class="sub">{_e(posture.get('availability_status', '--'))}</div>
      </div>
      <div class="kpi">
        <div class="k">Serviços</div>
        <div class="v">{svc_ok}/{svc_tot}</div>
        <div class="sub">DNS, Wi-Fi, NAS e SMB</div>
      </div>
      <div class="kpi">
        <div class="k">Internet (Velocidade)</div>
        <div class="v">{_e(dl_txt)}</div>
        <div class="sub">Up {_e(ul_txt)} • Ping {_e(ping_txt)}</div>
      </div>
      <div class="kpi">
        <div class="k">Saúde do Pi 3</div>
        <div class="v">{_e(sys_m.get('temp_c', '--'))} °C</div>
        <div class="sub mono">RAM {_e(sys_m.get('mem_used_mb', '--'))}/{_e(sys_m.get('mem_total_mb', '--'))} MB</div>
      </div>
    </div>

    <section class="card">
      <h2>Qualidade da Internet (SLA), Defesa ARP e Honeypot</h2>
      <table>
        <tbody>
          <tr><th style="width:220px;">SLA Últimas 24h</th><td>{_e(sla24_txt)}</td></tr>
          <tr><th>SLA Últimos 7 dias</th><td>{_e(sla7d_txt)}</td></tr>
          <tr><th>Defesa ARP / MITM</th><td>{_badge(arp.get('status_label', 'Ativo'), 'ok' if arp.get('gateway_ok', True) else 'crit')} Gateway <span class="mono">{_e(arp.get('gateway_ip'))}</span> • MAC baseline <span class="mono">{_e(arp.get('baseline_mac') or '—')}</span></td></tr>
          <tr><th>Honeypot LAN</th><td>Portas <span class="mono">{_e(', '.join(map(str, hp.get('active_ports') or [])))}</span> • {_e(hp.get('hits_24h', 0))} disparo(s) nas últimas 24h</td></tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Critérios de Postura de Segurança</h2>
      <table><tbody>{chk_rows}</tbody></table>
    </section>

    {ai_block}

    <section class="card">
      <h2>Eventos Recentes ({len(events)} registros)</h2>
      <table>
        <thead>
          <tr><th>Data / Hora</th><th>Evento</th><th>Categoria</th><th>Confiança</th><th>Situação</th></tr>
        </thead>
        <tbody>{ev_rows or '<tr><td colspan="5" class="sub">Nenhum evento registrado.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="card">
      <h2>Inventário da Rede LAN ({len(devices)} dispositivos)</h2>
      <table>
        <thead>
          <tr><th>Dispositivo / Marca</th><th>Tipo</th><th>IP</th><th>MAC</th><th>Confiança</th></tr>
        </thead>
        <tbody>{lan_rows or '<tr><td colspan="5" class="sub">Nenhum dispositivo registrado.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="card">
      <h2>Radar Wi-Fi Passivo ({len(aps)} redes no entorno • {len(wifi_inv)} BSSIDs no inventário legítimo)</h2>
      <table>
        <thead>
          <tr><th>SSID</th><th>BSSID</th><th>Ponto de acesso</th><th>Banda</th><th>Segurança</th></tr>
        </thead>
        <tbody>{inv_rows}</tbody>
      </table>
    </section>

    <footer class="rep-footer">
      <div><strong>Pi-Sentinel v8.0</strong> — Sentinela de Rede Local</div>
      <div>Desenvolvido por <strong>Roberto Felix Vieira</strong></div>
    </footer>
  </main>
</body>
</html>
"""
