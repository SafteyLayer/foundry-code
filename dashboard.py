"""Local Foundry-Code studio with a read-only governance and audit view."""

from __future__ import annotations

import argparse
import errno
import hashlib
from http.cookies import SimpleCookie
from datetime import datetime, timezone
from collections import deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import threading
from typing import Any
from urllib.parse import urlsplit

import main


ROOT_DIR = Path(__file__).resolve().parent
POLICY_PATH = ROOT_DIR / "policies.json"
LEDGER_PATH = ROOT_DIR / "audit_ledger.jsonl"
DATABASE_PATH = ROOT_DIR / "hl_funding.db"
DEMO_TIMEOUT_SECONDS = 30
MAX_DEMO_OUTPUT_CHARS = 16000
MAX_API_BODY_BYTES = 32_768
MAX_CHAT_CHARS = 12_000
ALERT_LIMIT = 25
SESSION_COOKIE = "foundry_studio"
SESSION_STATES: dict[str, dict[str, Any]] = {}
SESSION_LOCK = threading.RLock()


HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Foundry-Guard · Governance</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090b10; --surface: #11151d; --surface-2: #171d27;
      --line: #252d3a; --text: #f2f5fa; --muted: #97a2b3;
      --green: #5be0a1; --red: #ff737e; --amber: #f6c66b;
      --blue: #82b8ff; --radius: 18px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; color: var(--text);
      background: radial-gradient(ellipse at 12% -10%, #18263a 0, transparent 38%),
                  radial-gradient(ellipse at 100% 0%, #211a2a 0, transparent 30%), var(--bg);
    }
    .shell { width: min(1440px, calc(100% - 40px)); margin: auto; padding: 42px 0 64px; }
    header { display: flex; align-items: flex-start; justify-content: space-between; gap: 20px; margin-bottom: 28px; }
    .eyebrow { color: var(--blue); text-transform: uppercase; letter-spacing: .16em; font-size: 11px; font-weight: 700; }
    h1 { margin: 8px 0 7px; font-size: clamp(30px, 4vw, 44px); letter-spacing: -.045em; }
    .subtitle { margin: 0; color: var(--muted); font-size: 14px; }
    button {
      border: 1px solid #5989c9; color: #f8fbff; cursor: pointer; border-radius: 12px;
      background: linear-gradient(180deg, #3379cb, #205da5); padding: 12px 17px;
      font: inherit; font-size: 13px; font-weight: 700; box-shadow: 0 8px 24px #102d4c88;
    }
    button:hover { filter: brightness(1.13); }
    button:disabled { opacity: .6; cursor: wait; }
    .grid { display: grid; grid-template-columns: repeat(12, 1fr); gap: 16px; }
    .card {
      min-width: 0; border: 1px solid #ffffff12; border-radius: var(--radius);
      background: linear-gradient(145deg, #151a23ee, #10141bee);
      box-shadow: 0 18px 50px #0003; backdrop-filter: blur(14px); padding: 21px;
    }
    .kpis { grid-column: 1 / -1; display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; padding: 13px; }
    .metric { padding: 15px 17px; border-radius: 13px; background: #ffffff05; border: 1px solid #ffffff0a; }
    .metric-label { display: block; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .12em; }
    .metric-value { display: block; margin-top: 12px; font-size: 26px; font-weight: 700; letter-spacing: -.04em; }
    .metric-value.status { font-size: 16px; letter-spacing: .02em; }
    .good { color: var(--green); } .bad { color: var(--red); } .warn { color: var(--amber); }
    .policies { grid-column: 1 / -1; }
    .audit { grid-column: span 7; } .alerts { grid-column: span 5; }
    .section-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 17px; }
    h2 { margin: 0; font-size: 17px; letter-spacing: -.02em; }
    .section-note { color: var(--muted); font-size: 11px; }
    .policy-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 11px; }
    .policy { background: #080b10a8; border: 1px solid var(--line); border-radius: 14px; padding: 15px; }
    .policy.default { border-color: #8e6d32; background: linear-gradient(145deg, #251e12aa, #11151d); }
    .policy-title { display: flex; justify-content: space-between; align-items: center; margin-bottom: 13px; font-size: 13px; font-weight: 700; }
    .deny { color: var(--amber); font-size: 10px; text-transform: uppercase; letter-spacing: .1em; }
    .rule { margin-top: 10px; }
    .rule-label { display: block; color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: .1em; margin-bottom: 6px; }
    .badges { display: flex; flex-wrap: wrap; gap: 5px; }
    .badge { overflow-wrap: anywhere; background: #222b38; border: 1px solid #ffffff0d; border-radius: 7px; padding: 4px 7px; color: #cbd5e2; font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; }
    .badge.allow { color: var(--green); background: #123124; }
    .badge.deny-badge { color: var(--red); background: #351b21; }
    .table-wrap { overflow-x: auto; }
    table { border-collapse: collapse; width: 100%; font-size: 12px; }
    th { color: var(--muted); text-align: left; font-size: 10px; text-transform: uppercase; letter-spacing: .1em; font-weight: 600; }
    th, td { padding: 11px 9px; border-bottom: 1px solid #ffffff0d; vertical-align: top; }
    td { color: #dbe2eb; }
    .event { display: inline-block; border-radius: 6px; padding: 4px 6px; background: #1c2c40; color: var(--blue); font: 10px ui-monospace, monospace; white-space: nowrap; }
    .event.failed_spec_validation { background: #39251a; color: var(--amber); }
    .hash { color: #8996a8; font: 10px ui-monospace, monospace; white-space: nowrap; }
    .empty { color: var(--muted); text-align: center; padding: 28px 10px; font-size: 13px; }
    .alerts-table td:nth-child(2) { font-weight: 700; }
    .demo-output { display: none; margin-top: 16px; border-radius: 12px; padding: 14px; background: #080b10; border: 1px solid var(--line); }
    .demo-output.visible { display: block; }
    .demo-output pre { white-space: pre-wrap; overflow-wrap: anywhere; color: #cbd5e2; font: 12px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; margin: 0; max-height: 360px; overflow: auto; }
    .notice { color: var(--amber); font-size: 12px; margin-top: 12px; }
    footer { margin-top: 19px; color: #788394; font-size: 11px; text-align: right; }
    @media (max-width: 850px) { .audit, .alerts { grid-column: 1 / -1; } }
    @media (max-width: 600px) {
      .shell { width: min(100% - 24px, 1440px); padding-top: 26px; }
      header { flex-direction: column; } button { width: 100%; }
      .kpis { grid-template-columns: repeat(2, 1fr); }
      .metric { padding: 13px; } .metric-value { font-size: 22px; }
      .card { padding: 16px; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <header>
      <div>
        <div class="eyebrow">Foundry-Guard · Local control plane</div>
        <h1>Governance overview</h1>
        <p class="subtitle">Read-only view of policy boundaries, audit integrity, and governed agent telemetry.</p>
      </div>
      <button id="demo-button" type="button">Run Live Security Demo</button>
    </header>
    <div class="grid">
      <section class="card kpis" aria-label="Security metrics">
        <div class="metric"><span class="metric-label">Audit chain</span><span id="chain" class="metric-value status">Loading…</span></div>
        <div class="metric"><span class="metric-label">Governed executions</span><span id="executions" class="metric-value">—</span></div>
        <div class="metric"><span class="metric-label">Blocked policy / spec</span><span id="blocked" class="metric-value">—</span></div>
        <div class="metric"><span class="metric-label">Active policies</span><span id="policy-count" class="metric-value">—</span></div>
      </section>
      <section class="card policies">
        <div class="section-head"><h2>Tool capability matrix</h2><span class="section-note">Policy rules · default denies access</span></div>
        <div id="policies" class="policy-list"><div class="empty">Loading policy rules…</div></div>
      </section>
      <section class="card audit">
        <div class="section-head"><h2>Audit stream</h2><span class="section-note">Latest 25 records · hashes shortened</span></div>
        <div id="audit" class="table-wrap"><div class="empty">Loading audit records…</div></div>
      </section>
      <section class="card alerts">
        <div class="section-head"><h2>Alert telemetry</h2><span class="section-note">Read-only · latest signals</span></div>
        <div id="alerts" class="table-wrap"><div class="empty">Loading alerts…</div></div>
      </section>
    </div>
    <div id="notice" class="notice" role="status"></div>
    <section id="demo-output" class="demo-output" aria-live="polite">
      <div class="section-head"><h2>Security demo output</h2><span id="demo-result" class="section-note"></span></div>
      <pre id="demo-text"></pre>
    </section>
    <footer id="updated">Connecting to local status endpoint…</footer>
  </main>
  <script>
    const el = (id) => document.getElementById(id);
    const text = (value) => value === null || value === undefined ? "—" : String(value);
    function cell(value, className) {
      const node = document.createElement("td");
      if (className) node.className = className;
      node.textContent = text(value);
      return node;
    }
    function table(headers, rows, className = "") {
      const wrap = document.createElement("div");
      wrap.className = "table-wrap";
      if (!rows.length) {
        const empty = document.createElement("div");
        empty.className = "empty"; empty.textContent = "No records available.";
        wrap.append(empty); return wrap;
      }
      const tbl = document.createElement("table"); if (className) tbl.className = className;
      const thead = document.createElement("thead"), hr = document.createElement("tr");
      headers.forEach((label) => { const th = document.createElement("th"); th.textContent = label; hr.append(th); });
      thead.append(hr); tbl.append(thead);
      const body = document.createElement("tbody");
      rows.forEach((values) => {
        const tr = document.createElement("tr");
        values.forEach((value) => {
          if (value && typeof value === "object" && value.badge) {
            const td = document.createElement("td"), badge = document.createElement("span");
            badge.className = "event " + value.className; badge.textContent = value.badge; td.append(badge); tr.append(td);
          } else tr.append(cell(value, value && value.className));
        });
        body.append(tr);
      });
      tbl.append(body); wrap.append(tbl); return wrap;
    }
    function badges(values, allowed) {
      const wrap = document.createElement("div"); wrap.className = "badges";
      (Array.isArray(values) && values.length ? values : [allowed ? "none" : "deny all"]).forEach((value) => {
        const item = document.createElement("span");
        item.className = "badge " + (allowed ? "allow" : "deny-badge");
        item.textContent = String(value); wrap.append(item);
      });
      return wrap;
    }
    function renderPolicies(policies) {
      const host = el("policies"); host.replaceChildren();
      const entries = Object.entries(policies || {});
      if (!entries.length) { host.innerHTML = '<div class="empty">No policy file or policy entries are available.</div>'; return; }
      entries.forEach(([name, policy]) => {
        const card = document.createElement("article"); card.className = "policy" + (name === "default" ? " default" : "");
        const title = document.createElement("div"); title.className = "policy-title";
        const label = document.createElement("span"); label.textContent = name; title.append(label);
        if (name === "default") { const deny = document.createElement("span"); deny.className = "deny"; deny.textContent = "Deny by default"; title.append(deny); }
        card.append(title);
        [["Domains", policy.domains, Array.isArray(policy.domains) && policy.domains.length > 0],
         ["Write paths", policy.write_paths, Array.isArray(policy.write_paths) && policy.write_paths.length > 0],
         ["Subprocess", [policy.allow_subprocess ? "Allowed" : "Blocked"], !!policy.allow_subprocess]].forEach(([caption, values, allowed]) => {
          const row = document.createElement("div"); row.className = "rule";
          const heading = document.createElement("span"); heading.className = "rule-label"; heading.textContent = caption;
          row.append(heading, badges(values, allowed)); card.append(row);
        });
        host.append(card);
      });
    }
    function renderStatus(data) {
      const auditStatus = data.audit || {};
      el("chain").textContent = auditStatus.valid ? "CHAIN VERIFIED" : "INVALID";
      el("chain").className = "metric-value status " + (auditStatus.valid ? "good" : "bad");
      el("executions").textContent = text(data.counts?.governed_executions);
      el("blocked").textContent = text(data.counts?.blocked_events);
      el("policy-count").textContent = text(data.counts?.active_policies);
      renderPolicies(data.policies);
      el("audit").replaceChildren(table(["Timestamp (UTC)", "Event", "Script", "Exit", "SHA-256"], (data.audit?.recent || []).map((row) => [
        row.timestamp_utc, {badge: row.event || "unknown", className: row.event || ""},
        row.script, row.exit_code, {value: row.entry_hash, className: "hash"}
      ])));
      // Keep the hash in a dedicated monospaced cell without inserting ledger text as HTML.
      el("audit").querySelectorAll("tbody tr").forEach((row, index) => {
        const hashCell = row.lastElementChild;
        hashCell.className = "hash";
        hashCell.textContent = text(data.audit.recent[index]?.entry_hash).slice(0, 14) + "…";
      });
      el("alerts").replaceChildren(table(["Time (UTC)", "Coin", "Signal", "Funding"], (data.alerts?.rows || []).map((row) => [
        row.timestamp_utc, row.coin, row.signal_type, row.ann_funding
      ]), "alerts-table"));
      const errors = data.errors || [];
      el("notice").textContent = errors.join(" · ");
      el("updated").textContent = "Last refreshed " + new Date().toLocaleTimeString();
    }
    async function refresh() {
      try {
        const response = await fetch("/api/status", {cache: "no-store"});
        if (!response.ok) throw new Error("Status endpoint returned " + response.status);
        renderStatus(await response.json());
      } catch (error) {
        el("notice").textContent = "Could not load dashboard status: " + error.message;
      }
    }
    el("demo-button").addEventListener("click", async () => {
      const button = el("demo-button"), output = el("demo-output");
      button.disabled = true; button.textContent = "Running security demo…";
      el("demo-text").textContent = "Running the fixed offline demo. This may take up to 30 seconds.";
      el("demo-result").textContent = ""; output.classList.add("visible");
      try {
        const response = await fetch("/api/demo", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
        const result = await response.json();
        el("demo-text").textContent = result.output || result.error || "The demo returned no output.";
        el("demo-result").textContent = result.timed_out ? "Timed out safely" : (result.returncode === 0 ? "Completed" : "Exit " + text(result.returncode));
        await refresh();
      } catch (error) {
        el("demo-text").textContent = "Could not run demo: " + error.message;
      } finally {
        button.disabled = false; button.textContent = "Run Live Security Demo";
      }
    });
    refresh();
  </script>
</body>
</html>
"""

STUDIO_HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark"><title>Foundry-Code · Interactive Studio</title>
  <style>
    :root{color-scheme:dark;--bg:#111719;--panel:#192124;--panel2:#202a2d;--deep:#101719;--line:#344144;--ink:#e5ece8;--muted:#99aaa5;--quiet:#71817c;--lime:#c5e77b;--coral:#f08e76;--amber:#e7bd71;--blue:#8dbbc2;--mono:"SFMono-Regular",Consolas,"Liberation Mono",monospace;--sans:"Avenir Next",Avenir,"Segoe UI",sans-serif;font-family:var(--sans)}
    *{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 49% -20%,#304344 0,transparent 39%),var(--bg);color:var(--ink);font-size:13px}button,input,textarea,select{font:inherit}button{color:inherit}button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:2px solid var(--lime);outline-offset:2px}
    .top{height:58px;display:flex;align-items:center;justify-content:space-between;padding:0 22px;border-bottom:1px solid var(--line);background:#131a1c;position:sticky;top:0;z-index:4}.brand{display:flex;align-items:center;gap:11px;font-weight:750;letter-spacing:.04em}.brandmark{width:27px;height:27px;display:grid;place-items:center;color:var(--lime);border:1px solid #91ad61;border-radius:6px;background:#293526;font:16px Georgia}.brand small{font-weight:400;color:var(--quiet);letter-spacing:0;margin-left:7px}.top-right{display:flex;align-items:center;gap:15px;color:var(--muted);font-size:11px}.dot{width:7px;height:7px;display:inline-block;border-radius:50%;background:var(--lime);margin-right:6px}
    .layout{width:min(1680px,100%);margin:auto;padding:16px;display:grid;grid-template-columns:minmax(0,1fr) 360px;gap:14px;align-items:start}.work{display:grid;grid-template-columns:minmax(300px,.82fr) minmax(420px,1.18fr);gap:12px;min-width:0}.panel{border:1px solid var(--line);background:var(--panel);border-radius:9px;min-width:0;overflow:hidden}.heading{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:11px 13px;border-bottom:1px solid #293538}.heading h2{font-size:11px;text-transform:uppercase;letter-spacing:.1em;margin:0}.label{display:block;color:var(--quiet);text-transform:uppercase;font-size:9px;letter-spacing:.11em;margin-bottom:7px}.controls{padding:13px;display:grid;gap:13px}.modes{display:grid;grid-template-columns:1fr 1fr;gap:5px;padding:3px;background:var(--deep);border:1px solid var(--line);border-radius:7px}.modes button{border:0;background:transparent;color:var(--muted);border-radius:5px;padding:7px;cursor:pointer;font-size:11px}.modes button.selected{background:#344143;color:var(--ink)}select,input,textarea{color:var(--ink);background:#111819;border:1px solid var(--line);border-radius:6px;padding:9px;width:100%}.field-row{display:flex;gap:7px}.field-row>*{min-width:0}.button{border:1px solid var(--line);background:#283235;border-radius:6px;padding:8px 10px;cursor:pointer;font-size:11px;transition:background .15s,transform .15s}.button:hover{background:#354346}.button:active{transform:translateY(1px)}.button.primary{background:var(--lime);color:#1d2819;border-color:var(--lime);font-weight:700}.button.danger{color:#f1a18c;border-color:#75483e;background:#352522}.button.small{padding:6px 8px;font-size:10px}.button:disabled{opacity:.5;cursor:wait}
    .specs{padding:0 13px 12px;display:flex;flex-wrap:wrap;gap:6px}.spec{display:flex;align-items:center;gap:6px;background:#111819;border:1px solid var(--line);border-radius:6px;padding:5px 7px;color:#cbd6d1;font:10px var(--mono);overflow-wrap:anywhere}.spec button{border:0;background:none;color:var(--quiet);cursor:pointer;padding:0 2px}.spec button:hover{color:var(--coral)}.spec-empty{color:var(--quiet);font-size:11px}
    .chat{height:min(560px,60vh);min-height:360px;display:flex;flex-direction:column}.chatlog{flex:1;overflow:auto;padding:14px;display:flex;flex-direction:column;gap:13px}.message{display:grid;grid-template-columns:25px 1fr;gap:9px}.avatar{width:24px;height:24px;border-radius:6px;display:grid;place-items:center;font:10px var(--mono);background:#293c3c;color:var(--blue)}.message.assistant .avatar{background:#353b2b;color:var(--lime)}.role{font-size:10px;color:var(--muted);margin:1px 0 5px}.bodytext{font-size:11px;line-height:1.55;color:#c7d2cd;white-space:pre-wrap;overflow-wrap:anywhere}.compose{border-top:1px solid #293538;padding:10px}.compose textarea{resize:vertical;min-height:74px;font-size:11px;line-height:1.5}.compose-bottom{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:7px}.hint,.meta{color:var(--quiet);font-size:9px}.stats{display:flex;flex-wrap:wrap;gap:12px;padding:10px 13px;border-top:1px solid #293538;color:var(--muted);font:10px var(--mono)}.stats strong{font-weight:500;color:var(--ink)}.cost{color:var(--lime)!important}
    .editor{display:flex;flex-direction:column;min-height:440px}.editorbar{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 10px;border-bottom:1px solid #293538}.filename{color:var(--ink);font:10px var(--mono)}.actions{display:flex;gap:5px}.codebox,.diffbox,.output pre{overflow:auto;background:#12191b;margin:0;padding:13px;font:10px/1.7 var(--mono);white-space:pre;tab-size:4;min-height:220px;max-height:48vh;color:#dce5e0}.codebox{flex:1}.diffbox{max-height:250px;min-height:90px}.diffline{display:block}.diffline.add{background:#263521;color:#cde8ab}.diffline.remove{background:#382823;color:#f0a28e}.diffline.hunk{color:var(--blue)}.warnings{padding:0 13px 10px;color:var(--amber);font-size:10px;line-height:1.5}.action-panel{padding:12px;border-top:1px solid #293538;display:grid;gap:8px}.action-panel input{font:10px var(--mono)}.action-row{display:flex;gap:6px}.action-row>*{flex:1}.approval{padding:12px;border-top:1px solid #514c37;background:#27281f}.approval pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#d4d4c4;font:10px/1.5 var(--mono);margin:8px 0}.approval-buttons{display:flex;gap:7px}.approval-buttons>*{flex:1}
    .side{display:grid;gap:12px;position:sticky;top:72px;max-height:calc(100vh - 86px);overflow:auto}.metrics{display:grid;grid-template-columns:1fr 1fr;gap:8px;padding:10px}.metric{padding:10px;background:#111819;border:1px solid #293538;border-radius:6px}.metric span{display:block;color:var(--quiet);font-size:9px;text-transform:uppercase;letter-spacing:.1em}.metric strong{display:block;margin-top:7px;font:15px var(--mono)}.good{color:var(--lime)}.bad{color:var(--coral)}.policy-list{padding:8px 12px;display:grid;gap:8px}.policy-card{border-top:1px solid #ffffff0a;padding:9px 0}.policy-title{font-size:10px;font-weight:700;display:flex;justify-content:space-between}.policy-title em{font-style:normal;color:var(--amber);font-size:9px}.cap{margin-top:6px;color:var(--muted);font-size:9px;line-height:1.5;overflow-wrap:anywhere}.badge{font:9px var(--mono);color:var(--lime);margin-right:5px}.badge.denied{color:var(--coral)}.tablewrap{overflow:auto;max-height:250px}table{border-collapse:collapse;width:100%;font-size:9px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #ffffff0d;vertical-align:top}th{color:var(--quiet);text-transform:uppercase;font-size:8px;letter-spacing:.08em}td{color:#cbd6d1;overflow-wrap:anywhere}.empty{color:var(--quiet);padding:14px;font-size:10px;text-align:center}.event{color:var(--blue);font:9px var(--mono)}.hash{color:var(--quiet);font:9px var(--mono);white-space:nowrap}.output{display:none}.output.show{display:block}.output pre{white-space:pre-wrap;overflow-wrap:anywhere;min-height:30px;max-height:230px}.notice{padding:8px 12px;color:var(--amber);font-size:10px;line-height:1.45}.toast{position:fixed;bottom:14px;left:50%;transform:translate(-50%,12px);opacity:0;z-index:9;pointer-events:none;background:#263235;border:1px solid #526264;border-radius:7px;padding:10px 14px;max-width:calc(100vw - 24px);font-size:11px;transition:.18s}.toast.show{opacity:1;transform:translate(-50%,0)}.toast.error{border-color:#875748;color:#ffb6a0}
    @media(max-width:1120px){.layout{grid-template-columns:1fr}.side{position:static;max-height:none;grid-template-columns:1fr 1fr}.side .wide{grid-column:1/-1}}
    @media(max-width:760px){.top{padding:0 12px}.top-right .local{display:none}.layout{padding:10px}.work{grid-template-columns:1fr}.chat{height:420px}.side{grid-template-columns:1fr}.side .wide{grid-column:auto}.editor{min-height:350px}.codebox{max-height:45vh}}
  </style>
</head>
<body>
  <header class="top"><div class="brand"><span class="brandmark">F</span><span>FOUNDRY-CODE<small>Interactive Studio</small></span></div><div class="top-right"><span class="local"><i class="dot"></i>Local workspace</span><span id="connection">Connecting…</span><button class="button small" id="refresh" type="button">Refresh status</button></div></header>
  <main class="layout">
    <section class="work" aria-label="Coding workspace">
      <div>
        <section class="panel">
          <div class="heading"><h2>Session controls</h2><span class="meta" id="active-model">Loading model…</span></div>
          <div class="controls">
            <div><span class="label">Assistant mode</span><div class="modes"><button type="button" data-mode="chat" class="selected" aria-pressed="true">Chat</button><button type="button" data-mode="code" aria-pressed="false">Code</button></div></div>
            <div><label class="label" for="model">Available model</label><div class="field-row"><select id="model"></select><button class="button" id="apply-model" type="button">Apply</button></div></div>
          </div>
          <div class="heading"><h2>Session /spec rules</h2><button class="button small" id="clear-specs" type="button">Clear all</button></div>
          <form class="controls" id="spec-form"><div class="field-row"><input id="spec-rule" maxlength="500" placeholder="e.g. max_lines:250" aria-label="New specification rule"><button class="button primary" type="submit">Add rule</button></div></form>
          <div class="specs" id="specs"><span class="spec-empty">No active rules</span></div>
        </section>
        <section class="panel chat" style="margin-top:12px" aria-label="Assistant conversation">
          <div class="heading"><h2>Conversation</h2><span class="meta" id="mode-label">CHAT MODE</span></div>
          <div class="chatlog" id="chat-log" aria-live="polite"><div class="message assistant"><span class="avatar">F</span><div><div class="role">Foundry assistant</div><div class="bodytext">Start a conversation. Switch to Code mode when you want a complete Python script reviewed against your active specifications.</div></div></div></div>
          <form class="compose" id="chat-form"><textarea id="message" maxlength="12000" placeholder="Ask a question or describe a Python script…" required></textarea><div class="compose-bottom"><span class="hint">Enter to send · Shift+Enter for a new line</span><button class="button primary" id="send" type="submit">Send</button></div></form>
          <div class="stats"><span>Session tokens <strong id="tokens">0</strong></span><span>Input <strong id="input-tokens">0</strong></span><span>Output <strong id="output-tokens">0</strong></span><span>Cost <strong class="cost" id="cost">$0.00</strong></span></div>
        </section>
      </div>
      <section class="panel editor">
        <div class="editorbar"><span class="filename" id="working-name">workspace_script.py · working copy</span><div class="actions"><button class="button small" id="undo" type="button">Undo</button><button class="button small" id="save" type="button">Save</button><button class="button small primary" id="run" type="button">Run</button></div></div>
        <pre class="codebox" id="code" aria-label="Validated working code">No working code yet. Send a request in Code mode to create a candidate.</pre>
        <div class="warnings" id="warnings"></div>
        <div class="heading"><h2>Unified diff</h2><span class="meta" id="diff-count">No changes yet</span></div>
        <pre class="diffbox" id="diff">A generated candidate diff will appear here.</pre>
        <div class="action-panel"><label class="label" for="target">Save target inside the workspace</label><div class="field-row"><input id="target" value="solution.py" maxlength="500" aria-label="Workspace save filename"><button class="button" id="save-target" type="button">Save working code</button></div><div class="approval" id="approval" hidden></div><div class="action-row"><button class="button danger" id="demo" type="button">Run fixed security demo</button><span class="meta" id="editor-status">Nothing has been run automatically.</span></div><div class="output" id="output"><div class="label" id="output-title">Action output</div><pre id="output-text"></pre></div></div>
      </section>
    </section>
    <aside class="side" aria-label="Governance and audit">
      <section class="panel"><div class="heading"><h2>Governance overview</h2><span class="meta" id="updated">Loading</span></div><div class="metrics"><div class="metric"><span>Audit chain</span><strong id="chain">—</strong></div><div class="metric"><span>Governed runs</span><strong id="runs">0</strong></div><div class="metric"><span>Blocked events</span><strong id="blocked">0</strong></div><div class="metric"><span>Active passports</span><strong id="policy-count">0</strong></div></div><div class="notice" id="notice"></div></section>
      <section class="panel"><div class="heading"><h2>Tool capability matrix</h2><span class="meta">Default deny</span></div><div class="policy-list" id="policies"><div class="empty">Loading policies…</div></div></section>
      <section class="panel wide"><div class="heading"><h2>Audit stream</h2><span class="meta">Latest records</span></div><div class="tablewrap" id="audit"><div class="empty">Loading audit records…</div></div></section>
      <section class="panel wide"><div class="heading"><h2>Alert telemetry</h2><span class="meta">Read-only</span></div><div class="tablewrap" id="alerts"><div class="empty">No alert telemetry.</div></div></section>
    </aside>
  </main>
  <div class="toast" id="toast" role="status" aria-live="polite"></div>
  <script>
  (() => {
    "use strict";
    const $ = (id) => document.getElementById(id);
    const state = {mode:"chat", busy:false, overwrite:null, toastTimer:0};
    const fmt = (value) => Number(value || 0).toLocaleString();
    function toast(message, error=false) { const node=$("toast"); node.textContent=message; node.classList.toggle("error",error); node.classList.add("show"); clearTimeout(state.toastTimer); state.toastTimer=setTimeout(()=>node.classList.remove("show"),3600); }
    async function api(path, body) {
      const response=await fetch(path,{method:body===undefined?"GET":"POST",cache:"no-store",headers:body===undefined?{}:{"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body)});
      let result={}; try{result=await response.json()}catch(_){}
      if(!response.ok) throw new Error(result.error || `Request failed (${response.status})`);
      return result;
    }
    function addMessage(role, content) { const row=document.createElement("div"); row.className="message "+(role==="Foundry"?"assistant":""); const avatar=document.createElement("span"); avatar.className="avatar"; avatar.textContent=role==="Foundry"?"F":"You"; const body=document.createElement("div"); const who=document.createElement("div"); who.className="role"; who.textContent=role; const text=document.createElement("div"); text.className="bodytext"; text.textContent=content; body.append(who,text); row.append(avatar,body); $("chat-log").append(row); $("chat-log").scrollTop=$("chat-log").scrollHeight; }
    function table(hostId, headers, rows) { const host=$(hostId); host.replaceChildren(); if(!rows.length){const empty=document.createElement("div");empty.className="empty";empty.textContent="No records available.";host.append(empty);return} const t=document.createElement("table"),thead=document.createElement("thead"),hr=document.createElement("tr"); headers.forEach(label=>{const th=document.createElement("th");th.textContent=label;hr.append(th)});thead.append(hr);t.append(thead);const body=document.createElement("tbody");rows.forEach(values=>{const tr=document.createElement("tr");values.forEach((value,index)=>{const td=document.createElement("td");td.textContent=value==null?"—":String(value);if(index===1)td.className="event";if(index===4)td.className="hash";tr.append(td)});body.append(tr)});t.append(body);host.append(t); }
    function renderStudio(studio) {
      if(!studio)return;
      $("active-model").textContent=`${studio.provider || "unavailable"}:${studio.model || "—"}`;
      $("mode-label").textContent=`${state.mode.toUpperCase()} MODE`;
      $("tokens").textContent=fmt(studio.usage?.total_tokens); $("input-tokens").textContent=fmt(studio.usage?.input_tokens); $("output-tokens").textContent=fmt(studio.usage?.output_tokens); $("cost").textContent=studio.usage?.session_cost || "$0.00";
      const select=$("model"), selected=`${studio.provider}:${studio.model}`; select.replaceChildren();
      (studio.available_models||[]).forEach(entry=>entry.models.forEach(model=>{const option=document.createElement("option");option.value=`${entry.provider}:${model}`;option.textContent=option.value;if(option.value===selected)option.selected=true;select.append(option)}));
      if(!select.options.length){const option=document.createElement("option");option.textContent="No model configured";option.value="";select.append(option);$("send").disabled=true}
      const specs=$("specs");specs.replaceChildren();(studio.specs||[]).forEach(rule=>{const chip=document.createElement("span");chip.className="spec";const label=document.createElement("span");label.textContent=rule;const remove=document.createElement("button");remove.type="button";remove.textContent="×";remove.setAttribute("aria-label",`Remove ${rule}`);remove.addEventListener("click",async()=>{try{await api("/api/spec",{action:"remove",rule});await refresh()}catch(error){toast(error.message,true)}});chip.append(label,remove);specs.append(chip)});if(!(studio.specs||[]).length){const empty=document.createElement("span");empty.className="spec-empty";empty.textContent="No active rules";specs.append(empty)}
    }
    function renderStatus(data) {
      const audit=data.audit||{}, counts=data.counts||{}; $("connection").textContent="Connected"; $("chain").textContent=audit.valid?"VERIFIED":"INVALID"; $("chain").className=audit.valid?"good":"bad";
      $("runs").textContent=fmt(counts.governed_executions); $("blocked").textContent=fmt(counts.blocked_events); $("policy-count").textContent=fmt(counts.active_policies); $("updated").textContent=data.generated_at_utc?new Date(data.generated_at_utc).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}):"Updated";
      $("notice").textContent=(data.errors||[]).join(" · ");
      const policies=Object.entries(data.policies||{}), policyHost=$("policies");policyHost.replaceChildren();
      if(!policies.length){const empty=document.createElement("div");empty.className="empty";empty.textContent="No policy entries available.";policyHost.append(empty)}
      policies.forEach(([name,policy])=>{const card=document.createElement("article");card.className="policy-card";const title=document.createElement("div");title.className="policy-title";const nameNode=document.createElement("span");nameNode.textContent=name;title.append(nameNode);if(name==="default"){const badge=document.createElement("em");badge.textContent="DENY BY DEFAULT";title.append(badge)}card.append(title);[["Domains",policy.domains],["Write paths",policy.write_paths],["Subprocess",[policy.allow_subprocess?"Allowed":"Blocked"]]].forEach(([label,values])=>{const line=document.createElement("div");line.className="cap";const strong=document.createElement("span");strong.textContent=label+": ";line.append(strong);const vals=Array.isArray(values)&&values.length?values:["none"];vals.forEach(value=>{const b=document.createElement("span");b.className="badge "+((value==="Blocked"||value==="none")?"denied":"");b.textContent=String(value);line.append(b)});card.append(line)});policyHost.append(card)});
      table("audit",["Time","Event","Script","Exit","Receipt"],(audit.recent||[]).map(row=>[row.timestamp_utc,row.event,row.script,row.exit_code,row.entry_hash?String(row.entry_hash).slice(0,12)+"…":"—"]));
      table("alerts",["Time","Coin","Signal","Funding"],(data.alerts?.rows||[]).map(row=>[row.timestamp_utc,row.coin,row.signal_type,row.ann_funding]));
      renderStudio(data.studio);
      if(data.working_code){$("code").textContent=data.working_code;$("working-name").textContent="workspace_script.py · working copy"}
    }
    async function refresh(){try{renderStatus(await api("/api/status"))}catch(error){$("connection").textContent="Offline";$("notice").textContent=error.message}}
    function setMode(mode){state.mode=mode;document.querySelectorAll("[data-mode]").forEach(button=>{const selected=button.dataset.mode===mode;button.classList.toggle("selected",selected);button.setAttribute("aria-pressed",String(selected))});$("mode-label").textContent=`${mode.toUpperCase()} MODE`}
    document.querySelectorAll("[data-mode]").forEach(button=>button.addEventListener("click",()=>setMode(button.dataset.mode)));
    $("refresh").addEventListener("click",refresh);
    $("apply-model").addEventListener("click",async()=>{try{await api("/api/model",{selection:$("model").value});await refresh();toast("Model selection updated.")}catch(error){toast(error.message,true)}});
    $("spec-form").addEventListener("submit",async event=>{event.preventDefault();const rule=$("spec-rule").value.trim();if(!rule)return;try{await api("/api/spec",{action:"add",rule});$("spec-rule").value="";await refresh();toast("Specification added.")}catch(error){toast(error.message,true)}});
    $("clear-specs").addEventListener("click",async()=>{try{await api("/api/spec",{action:"clear"});await refresh();toast("Session specifications cleared.")}catch(error){toast(error.message,true)}});
    $("chat-form").addEventListener("submit",async event=>{event.preventDefault();const input=$("message"),message=input.value.trim();if(!message)return;const send=$("send");send.disabled=true;send.textContent="Working…";addMessage("You",message);try{const result=await api("/api/chat",{message,mode:state.mode});addMessage("Foundry",result.reply||"The assistant returned no text.");if(result.code!==undefined){$("code").textContent=result.code;$("diff").replaceChildren();result.diff.split("\n").forEach(line=>{if(!line)return;const span=document.createElement("span");span.className="diffline "+(line.startsWith("+")&&!line.startsWith("+++")?"add":line.startsWith("-")&&!line.startsWith("---")?"remove":line.startsWith("@@")?"hunk":"");span.textContent=line;$("diff").append(span)});$("diff-count").textContent=`+${result.added_lines} −${result.removed_lines} lines · ${result.line_count} total`;$("warnings").textContent=(result.token_guard_warnings||[]).join(" · ")||"No Token Guard warnings."; $("editor-status").textContent="Contract passed · candidate ready for review";}input.value="";}catch(error){addMessage("Foundry",error.message);toast(error.message,true)}finally{await refresh();send.disabled=false;send.textContent="Send"}});
    $("message").addEventListener("keydown",event=>{if(event.key==="Enter"&&!event.shiftKey){event.preventDefault();$("chat-form").requestSubmit()}});
    function showOutput(title,text){$("output-title").textContent=title;$("output-text").textContent=text||"No output."; $("output").classList.add("show")}
    function showApproval(title,copy,buttons){const host=$("approval");host.hidden=false;host.replaceChildren();const label=document.createElement("strong");label.textContent=title;const desc=document.createElement("div");desc.className="meta";desc.textContent=copy;host.append(label,desc);if(buttons){const row=document.createElement("div");row.className="approval-buttons";buttons.forEach(({label,action,kind})=>{const button=document.createElement("button");button.type="button";button.className="button "+(kind||"");button.textContent=label;button.addEventListener("click",action,{once:true});row.append(button)});host.append(row)}}
    $("run").addEventListener("click",async()=>{const button=$("run");button.disabled=true;button.textContent="Checking…";$("approval").hidden=true;try{const result=await api("/api/run",{});if(result.approval_required){const passport=JSON.stringify(result.passport,null,2);showApproval("Review proposed passport",`${result.script} has no registered passport. Approve the listed capabilities, or run with the default deny policy.`,[{label:"Approve passport and run",kind:"primary",action:()=>executeRun(true,result.script_sha256)},{label:"Run with deny-by-default",action:()=>executeRun(false,result.script_sha256)}]);const pre=document.createElement("pre");pre.textContent=passport;$("approval").insertBefore(pre,$("approval").lastElementChild);toast("Review the passport before execution.");return}finishRun(result)}catch(error){toast(error.message,true)}finally{button.disabled=false;button.textContent="Run"}});
    async function executeRun(approve,digest){$("approval").hidden=true;try{const result=await api("/api/run",{approve_passport:approve,script_sha256:digest});if(result.approval_required){toast(result.error||"The working script changed. Review the new passport.",true);$("run").click();return}finishRun(result)}catch(error){toast(error.message,true)}}
    function finishRun(result){showOutput("Guarded run output",`Exit: ${result.returncode}\nPolicy: ${result.policy_profile}\nSHA-256: ${result.receipt}\n\n${result.output||"(no output)"}`);$("editor-status").textContent=`Run finished · exit ${result.returncode}`;toast(result.returncode===0?"Guarded run completed.":`Run exited with status ${result.returncode}.`);refresh()}
    $("save-target").addEventListener("click",async()=>{const filename=$("target").value.trim();if(!filename)return toast("Enter a workspace filename.",true);try{const result=await api("/api/save",{filename});if(result.overwrite_required){state.overwrite={filename,sha:result.current_sha256};showApproval("Confirm overwrite",`${result.filename} already exists. Its current SHA-256 is ${result.current_sha256}. A backup will be created before replacement.`,[{label:"Cancel",action:async()=>{state.overwrite=null;$("approval").hidden=true;await api("/api/save",{filename,approve_overwrite:false})}},{label:"Back up and overwrite",kind:"primary",action:()=>confirmSave()}]);return}if(result.saved){$("target").value=result.filename;showOutput("Save receipt",`${result.filename}\nSHA-256: ${result.sha256}\nLines: ${result.line_count}`);$("editor-status").textContent=`Saved ${result.filename}`;await refresh();toast("Working code saved.")}}catch(error){toast(error.message,true)}});
    async function confirmSave(){if(!state.overwrite)return;const {filename,sha}=state.overwrite;state.overwrite=null;$("approval").hidden=true;try{const result=await api("/api/save",{filename,approve_overwrite:true,expected_sha256:sha});showOutput("Save receipt",`${result.filename}\nBackup: ${result.backup}\nSHA-256: ${result.sha256}`);$("editor-status").textContent=`Saved ${result.filename}`;await refresh();toast("Saved with a backup.")}catch(error){toast(error.message,true)}}
    $("undo").addEventListener("click",async()=>{if(!confirm("Restore the latest saved file from its backup?"))return;try{const result=await api("/api/undo",{});$("target").value=result.filename;$("editor-status").textContent=`Restored ${result.filename}`;await refresh();showOutput("Restore receipt",`${result.filename}\nSHA-256: ${result.sha256}`);toast("Backup restored.")}catch(error){toast(error.message,true)}});
    $("demo").addEventListener("click",async event=>{const button=event.currentTarget;button.disabled=true;try{const result=await api("/api/demo",{});showOutput("Fixed security demo",`${result.timed_out?"Timed out":`Exit: ${result.returncode}`}\n\n${result.output||result.error||"(no output)"}`);toast(result.returncode===0?"Demo completed.":"Demo finished.");await refresh()}catch(error){toast(error.message,true)}finally{button.disabled=false}});
    refresh();
  })();
  </script>
</body>
</html>
"""
HTML_PAGE = STUDIO_HTML_PAGE


def _read_policies() -> tuple[dict[str, Any], str | None]:
    try:
        if POLICY_PATH.is_symlink():
            return {}, "Policy file cannot be a symbolic link."
        data = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("policy file must contain a JSON object")
        policies = {
            str(name): value for name, value in data.items()
            if isinstance(value, dict)
        }
        return policies, None
    except FileNotFoundError:
        return {}, "Policy file is missing."
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        return {}, f"Could not read policies: {error}"


def _read_alerts() -> tuple[list[dict[str, Any]], str | None]:
    if DATABASE_PATH.is_symlink():
        return [], "Alert database cannot be a symbolic link."
    if not DATABASE_PATH.is_file():
        return [], None
    try:
        uri = DATABASE_PATH.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """SELECT timestamp_utc, coin, signal_type, ann_funding,
                          delta_funding, mark_px, oi_usd
                   FROM alerts ORDER BY timestamp_utc DESC LIMIT ?""",
                (ALERT_LIMIT,),
            ).fetchall()
        return [dict(row) for row in rows], None
    except sqlite3.Error as error:
        # A database without the optional alerts table is a valid empty state.
        if "no such table: alerts" in str(error).lower():
            return [], None
        return [], f"Could not read alert telemetry: {error}"
    except OSError as error:
        return [], f"Could not read alert telemetry: {error}"


def _read_recent_audit_entries() -> tuple[list[dict[str, Any]], str | None]:
    """Read the most recent ledger lines independently of chain verification."""
    if LEDGER_PATH.is_symlink():
        return [], "Audit ledger cannot be a symbolic link."
    recent_lines: deque[tuple[int, str]] = deque(maxlen=25)
    try:
        with LEDGER_PATH.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                recent_lines.append((line_number, line))
    except FileNotFoundError:
        return [], None
    except (OSError, UnicodeError) as error:
        return [], f"Could not read recent audit records: {error}"

    entries = []
    for line_number, line in recent_lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            entry = None
        if isinstance(entry, dict):
            entries.append({
                "timestamp_utc": entry.get("timestamp_utc"),
                "event": entry.get("event", "unknown"),
                "script": entry.get("script"),
                "exit_code": entry.get("exit_code"),
                "entry_hash": entry.get("entry_hash"),
            })
        else:
            entries.append({
                "timestamp_utc": None,
                "event": "malformed_record",
                "script": f"Unreadable ledger line {line_number}",
                "exit_code": None,
                "entry_hash": None,
            })
    return entries[::-1], None


def get_status() -> dict[str, Any]:
    """Collect status without writing to the policy, ledger, or alert database."""
    errors: list[str] = []
    policies, policy_error = _read_policies()
    if policy_error:
        errors.append(policy_error)

    try:
        verification = main.verify_audit_ledger()
        verified_entries = verification.get("entries", [])
        if not isinstance(verified_entries, list):
            verified_entries = []
        audit_valid = bool(verification.get("valid"))
        audit_error = verification.get("error")
        audit_line = verification.get("line")
    except Exception as error:  # Surface verifier failures as dashboard state.
        verified_entries = []
        audit_valid = False
        audit_error = f"Could not verify audit chain: {error}"
        audit_line = None
    if audit_error:
        errors.append(f"Audit verification: {audit_error}")

    governed_executions = sum(
        1 for entry in verified_entries if entry.get("event") == "tool_execution"
    )
    blocked_policy = sum(
        1 for entry in verified_entries
        if entry.get("event") == "tool_execution" and entry.get("exit_code") == 77
    )
    failed_specs = sum(
        1 for entry in verified_entries if entry.get("event") == "failed_spec_validation"
    )
    recent, ledger_error = _read_recent_audit_entries()
    if ledger_error:
        errors.append(ledger_error)

    alerts, alert_error = _read_alerts()
    if alert_error:
        errors.append(alert_error)

    return {
        "audit": {
            "valid": audit_valid,
            "line": audit_line,
            "error": audit_error,
            "records": len(verified_entries),
            "recent": recent,
        },
        "counts": {
            "governed_executions": governed_executions,
            "blocked_policy": blocked_policy,
            "failed_specs": failed_specs,
            "blocked_events": blocked_policy + failed_specs,
            "active_policies": sum(1 for name in policies if name != "default"),
        },
        "policies": policies,
        "alerts": {"available": not alert_error and DATABASE_PATH.is_file(), "rows": alerts},
        "errors": errors,
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def _session_id(handler: BaseHTTPRequestHandler) -> str:
    cookies = SimpleCookie()
    try:
        cookies.load(handler.headers.get("Cookie", ""))
    except Exception:
        cookies = SimpleCookie()
    morsel = cookies.get(SESSION_COOKIE)
    session_id = morsel.value if morsel else ""
    if not session_id or len(session_id) > 128:
        session_id = secrets.token_urlsafe(32)
        handler._studio_session_cookie = session_id
    return session_id


def _session_state(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    session_id = _session_id(handler)
    with SESSION_LOCK:
        state = SESSION_STATES.get(session_id)
        if state is None:
            try:
                script_path, working_code = _read_working_script()
            except main.AssistantError:
                script_path, working_code = Path(main.SCRIPT_PATH), ""
            assistant = main.CodingAssistant()
            assistant.loaded_script_target = script_path.name
            assistant.loaded_script_snapshot = working_code or None
            assistant.loaded_script_context = (
                (script_path.name, working_code) if working_code else None
            )
            state = {
                "assistant": assistant,
                "mode": "chat",
                "working_code": working_code,
                "latest_target": None,
            }
            SESSION_STATES[session_id] = state
        return state


def _assistant_payload(assistant: main.CodingAssistant, mode: str) -> dict[str, Any]:
    providers = []
    for provider in main.PROVIDER_ORDER:
        if provider not in assistant.provider_configs:
            continue
        models = (
            main.FREE_MODELS[provider]
            if provider in {"gemini", "openrouter"}
            else (assistant.provider_configs[provider]["default_model"],)
        )
        providers.append({"provider": provider, "models": list(models)})
    return {
        "provider": assistant.provider,
        "model": assistant.model,
        "available_models": providers,
        "mode": mode,
        "specs": list(assistant.active_specs),
        "usage": {
            "input_tokens": assistant.total_input_tokens,
            "output_tokens": assistant.total_output_tokens,
            "total_tokens": assistant.total_input_tokens + assistant.total_output_tokens,
            "session_cost": "$0.00",
        },
    }


def _working_script_path() -> Path:
    """Return only the configured fixed script after checking its workspace boundary."""
    path = Path(main.SCRIPT_PATH)
    workspace = Path(main.WORKSPACE_DIR).resolve()
    if path.is_symlink():
        raise main.AssistantError("The working script cannot be a symbolic link.")
    try:
        resolved = path.resolve()
        resolved.relative_to(workspace)
    except (OSError, RuntimeError, ValueError):
        raise main.AssistantError(
            "The working script must resolve inside the workspace."
        ) from None
    if not resolved.is_file() and resolved.exists():
        raise main.AssistantError("The working script is not a regular file.")
    return resolved


def _read_working_script() -> tuple[Path, str]:
    path = _working_script_path()
    try:
        return path, path.read_text(encoding="utf-8") if path.exists() else ""
    except UnicodeError:
        raise main.AssistantError("The working script is not valid UTF-8 text.") from None
    except OSError as error:
        raise main.AssistantError(f"Could not read the working script: {error}") from None


def _request_body(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        raise ValueError("A valid Content-Length header is required.") from None
    if length < 0:
        raise ValueError("Invalid request size.")
    if length > MAX_API_BODY_BYTES:
        raise OverflowError("Request body is too large.")
    content_type = handler.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise ValueError("Content-Type must be application/json.")
    raw = handler.rfile.read(length) if length else b"{}"
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("Request body must contain valid JSON.") from None
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    return payload


def _only_fields(payload: dict[str, Any], allowed: set[str]) -> None:
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError(
            "Unsupported request field(s): " + ", ".join(sorted(unknown))
        )


def _allowed_origin_host(host: str, scheme: str) -> tuple[str, int | None] | None:
    try:
        parsed = urlsplit("//" + host)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return None
    if not hostname or parsed.username or parsed.password:
        return None
    local = hostname in {"127.0.0.1", "localhost", "::1"}
    preview = any(
        hostname.endswith(suffix)
        for suffix in (".replit.dev", ".replit.app", ".repl.co")
    )
    if (local and scheme != "http") or (preview and scheme != "https"):
        return None
    if not local and not preview:
        return None
    return hostname, port


def _same_origin(handler: BaseHTTPRequestHandler) -> bool:
    origin = handler.headers.get("Origin")
    if not origin:
        return False
    try:
        parsed = urlsplit(origin)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            return False
        origin_port = parsed.port
        origin_host = (parsed.hostname or "").lower().rstrip(".")
        host_parts = _allowed_origin_host(handler.headers.get("Host", ""), parsed.scheme)
        if not origin_host or host_parts is None:
            return False
        host_name, host_port = host_parts
        if origin_host != host_name:
            return False
        default_port = 443 if parsed.scheme == "https" else 80
        return (origin_port or default_port) == (host_port or default_port)
    except ValueError:
        return False


def _action_error(handler: BaseHTTPRequestHandler, status: int, message: str) -> None:
    handler._json(status, {"error": message})


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "FoundryGuardDashboard/1.0"
    sys_version = ""

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
        session_cookie = getattr(self, "_studio_session_cookie", None)
        if session_cookie:
            secure = (
                "; Secure"
                if self.headers.get("X-Forwarded-Proto") == "https"
                or _allowed_origin_host(self.headers.get("Host", ""), "https")
                else ""
            )
            self.send_header(
                "Set-Cookie",
                f"{SESSION_COOKIE}={session_cookie}; Path=/; HttpOnly; SameSite=Strict{secure}",
            )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body)

    def do_GET(self) -> None:
        if self.path == "/":
            _session_state(self)
            self._send(200, "text/html; charset=utf-8", HTML_PAGE.encode("utf-8"))
        elif self.path == "/favicon.ico":
            self._send(204, "image/x-icon", b"")
        elif self.path == "/api/status":
            state = _session_state(self)
            with SESSION_LOCK:
                payload = get_status()
                payload["studio"] = _assistant_payload(
                    state["assistant"], state["mode"]
                )
                payload["working_code"] = state["working_code"] or ""
            self._json(200, payload)
        else:
            self._json(404, {"error": "Not found"})

    def _is_same_origin(self) -> bool:
        return _same_origin(self)

    def _demo(self) -> None:
        result = subprocess.run(
            ["python3", "main.py", "--demo"],
            cwd=ROOT_DIR,
            capture_output=True,
            text=True,
            timeout=DEMO_TIMEOUT_SECONDS,
            check=False,
        )
        output = ((result.stdout or "") + (result.stderr or ""))[-MAX_DEMO_OUTPUT_CHARS:]
        self._json(200, {
            "returncode": result.returncode,
            "output": output,
            "timed_out": False,
        })

    def _chat(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"message", "mode"})
        message = payload.get("message")
        mode = payload.get("mode")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("A non-empty message is required.")
        if len(message) > MAX_CHAT_CHARS:
            raise OverflowError("The message is too long.")
        if mode is None:
            mode = "chat"
        if mode not in {"chat", "code"}:
            raise ValueError("Mode must be chat or code.")

        state = _session_state(self)
        with SESSION_LOCK:
            assistant = state["assistant"]
            assistant.ensure_configured()
            state["mode"] = mode
            try:
                completion = assistant.respond(message.strip(), is_code=(mode == "code"))
                response: dict[str, Any] = {
                    "reply": completion.text,
                    "mode": mode,
                    "model": f"{completion.provider}:{completion.model}",
                    "usage": _assistant_payload(assistant, mode)["usage"],
                    "turn_usage": {
                        "input_tokens": completion.input_tokens,
                        "output_tokens": completion.output_tokens,
                    },
                }
                if mode == "code":
                    candidate = main.extract_code(completion.text)
                    before_path, before = _read_working_script()
                    compliant = main._ensure_spec_compliance(assistant, candidate)
                    if compliant is None:
                        self._json(422, {
                            "error": "The candidate did not pass its specification after the allowed repairs.",
                            "reply": completion.text,
                            "usage": _assistant_payload(assistant, mode)["usage"],
                        })
                        return
                    if len(compliant) > 100_000:
                        self._json(413, {"error": "The generated script is too large."})
                        return
                    main._save_code(compliant)
                    if assistant.messages and assistant.messages[-1]["role"] == "assistant":
                        response["reply"] = assistant.messages[-1]["content"]
                    diff, added, removed = main._render_unified_diff(
                        before, compliant, before_path.name, before_path.name
                    )
                    state["working_code"] = compliant
                    response.update({
                        "code": compliant,
                        "diff": diff,
                        "added_lines": added,
                        "removed_lines": removed,
                        "line_count": main.source_line_count(compliant),
                        "token_guard_warnings": main.token_guard_warnings(compliant),
                    })
                response["usage"] = _assistant_payload(assistant, mode)["usage"]
                self._json(200, response)
            except main.AssistantError as error:
                self._json(502, {"error": str(error)})

    def _select_model(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"selection"})
        selection = payload.get("selection")
        if not isinstance(selection, str) or not selection.strip() or len(selection) > 300:
            raise ValueError("A valid model selection is required.")
        state = _session_state(self)
        with SESSION_LOCK:
            state["assistant"].select_model(selection)
            self._json(200, {"studio": _assistant_payload(
                state["assistant"], state["mode"]
            )})

    def _spec(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"action", "rule"})
        action = payload.get("action")
        state = _session_state(self)
        with SESSION_LOCK:
            assistant = state["assistant"]
            if action == "add":
                raw_rule = payload.get("rule")
                if not isinstance(raw_rule, str) or len(raw_rule) > 500:
                    raise ValueError("A specification rule must be 1–500 characters.")
                normalized = main.normalize_spec_rule(raw_rule)
                if normalized not in assistant.active_specs:
                    assistant.active_specs.append(normalized)
            elif action == "remove":
                rule = payload.get("rule")
                if not isinstance(rule, str):
                    raise ValueError("Choose a specification rule to remove.")
                if rule not in assistant.active_specs:
                    self._json(404, {"error": "That specification is not active."})
                    return
                assistant.active_specs.remove(rule)
            elif action == "clear":
                assistant.active_specs.clear()
            else:
                raise ValueError("Action must be add, remove, or clear.")
            self._json(200, {"studio": _assistant_payload(
                assistant, state["mode"]
            )})

    def _run(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"approve_passport", "script_sha256"})
        approval = payload.get("approve_passport")
        if approval is not None and not isinstance(approval, bool):
            raise ValueError("Passport approval must be true or false.")
        reviewed_digest = payload.get("script_sha256")
        if reviewed_digest is not None and (
            not isinstance(reviewed_digest, str)
            or len(reviewed_digest) != 64
            or any(char not in "0123456789abcdef" for char in reviewed_digest.lower())
        ):
            raise ValueError("The reviewed script receipt is invalid.")
        state = _session_state(self)
        with SESSION_LOCK:
            path, code = _read_working_script()
            if not code.strip():
                raise main.AssistantError("Generate working code before running it.")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            policies = main._load_tool_policies()
            filename = path.name
            policy = policies.get(filename)
            profile = filename
            if policy is None:
                proposal = main.propose_passport(code)
                if approval is None:
                    self._json(200, {
                        "approval_required": True,
                        "passport": proposal,
                        "script": filename,
                        "script_sha256": digest,
                    })
                    return
                if reviewed_digest != digest:
                    self._json(409, {
                        "error": "The working script changed after review. Review the current code and passport before running.",
                        "approval_required": True,
                        "passport": proposal,
                        "script": filename,
                        "script_sha256": digest,
                    })
                    return
                if approval:
                    policy = main._save_passport(filename, proposal)
                    profile = filename
                else:
                    profile = "default"
                    policy = policies.get("default") or {
                        "domains": [], "write_paths": [], "allow_subprocess": False,
                    }
            result = main._run_guarded_script(
                path, [], tuple(policy.get("domains", [])), "tool_execution",
                profile, policy,
            )
            output = "\n".join(
                part for part in (result.stdout or "", result.stderr or "") if part
            )[-MAX_DEMO_OUTPUT_CHARS:]
            self._json(200, {
                "approval_required": False,
                "returncode": result.returncode,
                "output": output,
                "receipt": digest,
                "policy_profile": profile,
                "studio": _assistant_payload(state["assistant"], state["mode"]),
            })

    def _save(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"filename", "approve_overwrite", "expected_sha256"})
        filename = payload.get("filename")
        approval = payload.get("approve_overwrite")
        expected_digest = payload.get("expected_sha256")
        if not isinstance(filename, str) or not filename.strip() or len(filename) > 500:
            raise ValueError("A workspace filename is required.")
        if approval is not None and not isinstance(approval, bool):
            raise ValueError("Overwrite approval must be true or false.")
        if expected_digest is not None and (
            not isinstance(expected_digest, str)
            or len(expected_digest) != 64
            or any(char not in "0123456789abcdef" for char in expected_digest.lower())
        ):
            raise ValueError("The expected file receipt is invalid.")

        state = _session_state(self)
        with SESSION_LOCK:
            _script_path, code = _read_working_script()
            if not code:
                raise main.AssistantError("Generate working code before saving it.")
            target = main._resolve_save_target(filename)
            if not target.parent.is_dir():
                raise main.AssistantError("The save target folder does not exist.")
            if target.is_dir() or (target.exists() and not target.is_file()):
                raise main.AssistantError("The save target is not a regular file.")
            relative = os.path.relpath(target, main.WORKSPACE_DIR)
            if target.exists():
                previous = target.read_bytes()
                current_digest = hashlib.sha256(previous).hexdigest()
                if approval is None:
                    self._json(200, {
                        "overwrite_required": True,
                        "filename": relative,
                        "current_sha256": current_digest,
                    })
                    return
                if not approval:
                    self._json(200, {"saved": False, "cancelled": True})
                    return
                if expected_digest != current_digest:
                    self._json(409, {
                        "error": "The target changed after review. Review its current version before overwriting.",
                        "current_sha256": current_digest,
                    })
                    return
                backup = Path(f"{target}.bak")
                if backup.is_symlink() or (backup.exists() and not backup.is_file()):
                    raise main.AssistantError("The backup path is not a safe regular file.")
                backup.write_bytes(previous)
                target.write_text(code, encoding="utf-8")
                event = "confirmed_save_overwrite"
            else:
                try:
                    with target.open("x", encoding="utf-8") as destination:
                        destination.write(code)
                except FileExistsError:
                    self._json(409, {
                        "error": "The file appeared while saving. Review it before overwriting."
                    })
                    return
                event = "studio_save"
            digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
            main._append_audit_entry(event, relative, digest)
            assistant = state["assistant"]
            assistant.latest_script_target = relative
            state["latest_target"] = relative
            self._json(200, {
                "saved": True,
                "filename": relative,
                "backup": f"{relative}.bak" if event == "confirmed_save_overwrite" else None,
                "sha256": digest,
                "line_count": main.source_line_count(code),
            })

    def _undo(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"filename"})
        filename = payload.get("filename", "")
        if not isinstance(filename, str) or len(filename) > 500:
            raise ValueError("The restore filename is invalid.")
        state = _session_state(self)
        with SESSION_LOCK:
            assistant = state["assistant"]
            selected = filename.strip() or assistant.latest_script_target
            if not selected:
                raise main.AssistantError("Save or choose a file before using Undo.")
            main._handle_undo_command(assistant, selected)
            try:
                restored = main._resolve_workspace_file(selected, add_python_suffix=True)
                restored_bytes = restored.read_bytes()
                digest = hashlib.sha256(restored_bytes).hexdigest()
            except OSError as error:
                raise main.AssistantError(f"Could not read the restored file: {error}") from None
            _working_path, state["working_code"] = _read_working_script()
            self._json(200, {
                "restored": True,
                "filename": os.path.relpath(restored, main.WORKSPACE_DIR),
                "sha256": digest,
            })

    def do_POST(self) -> None:
        routes = {
            "/api/chat", "/api/model", "/api/spec", "/api/run",
            "/api/save", "/api/undo", "/api/demo",
        }
        if self.path not in routes:
            self._json(404, {"error": "Not found"})
            return
        if not self._is_same_origin():
            self._json(403, {"error": "Same-origin request required"})
            return
        try:
            payload = _request_body(self)
        except OverflowError as error:
            self._json(413, {"error": "Request body is too large"})
            return
        except ValueError as error:
            _action_error(self, 400, str(error))
            return
        try:
            if self.path == "/api/demo":
                _only_fields(payload, set())
                self._demo()
            elif self.path == "/api/chat":
                self._chat(payload)
            elif self.path == "/api/model":
                self._select_model(payload)
            elif self.path == "/api/spec":
                self._spec(payload)
            elif self.path == "/api/run":
                self._run(payload)
            elif self.path == "/api/save":
                self._save(payload)
            else:
                self._undo(payload)
        except OverflowError as error:
            _action_error(self, 413, str(error))
        except ValueError as error:
            _action_error(self, 400, str(error))
        except main.AssistantError as error:
            _action_error(self, 400, str(error))
        except subprocess.TimeoutExpired as error:
            stdout = error.stdout or ""
            stderr = error.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            output = (stdout + stderr)[-MAX_DEMO_OUTPUT_CHARS:]
            self._json(504, {
                "returncode": None,
                "output": output,
                "timed_out": True,
                "error": f"Demo exceeded {DEMO_TIMEOUT_SECONDS} seconds.",
            })
        except OSError as error:
            self._json(500, {"error": str(error)})

    def log_message(self, _format: str, *_args: Any) -> None:
        return


class DualStackThreadingHTTPServer(ThreadingHTTPServer):
    """IPv6 listener that also accepts IPv4-mapped connections."""

    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()
        except OSError:
            self.socket.close()
            raise


IPV6_UNAVAILABLE_ERRNOS = {
    errno.EAFNOSUPPORT,
    errno.EPROTONOSUPPORT,
    errno.ENOPROTOOPT,
    errno.EINVAL,
}


def _create_http_server(host: str, port: int) -> ThreadingHTTPServer:
    if host in {"0.0.0.0", "::"}:
        try:
            return DualStackThreadingHTTPServer(("::", port), DashboardHandler)
        except OSError as error:
            if error.errno not in IPV6_UNAVAILABLE_ERRNOS:
                raise
            fallback_host = "0.0.0.0"
            print(
                "[warning]IPv6 is unavailable; Foundry-Code Studio is "
                "falling back to IPv4.[/warning]"
            )
            return ThreadingHTTPServer((fallback_host, port), DashboardHandler)
    return ThreadingHTTPServer((host, port), DashboardHandler)


def main_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local Foundry-Code interactive studio.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    parser.add_argument("--port", type=int, default=5000, help="HTTP port (default: 5000)")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = _create_http_server(args.host, args.port)
    server.daemon_threads = True
    bound_host = server.server_address[0]
    display_host = f"[{bound_host}]" if ":" in bound_host else bound_host
    print(f"Foundry-Code Interactive Studio: http://{display_host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
