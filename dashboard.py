"""Local Foundry-Code studio with a read-only governance and audit view."""

from __future__ import annotations

import argparse
import ctypes
from contextlib import nullcontext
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
import time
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

# Public demo mode: set by --public-demo or FOUNDRY_PUBLIC_DEMO=1.
PUBLIC_DEMO = os.environ.get("FOUNDRY_PUBLIC_DEMO") == "1"
# Visitor code execution stays off in public mode unless explicitly enabled:
# Foundry-Guard is a Python-level check, not an operating-system sandbox.
PUBLIC_RUN = os.environ.get("FOUNDRY_PUBLIC_RUN") == "1"
MAX_PUBLIC_SESSIONS = 500
AUDIT_LOCK = threading.RLock()
RATE_WINDOW_SECONDS = 3600
RATE_LIMITS = {"chat": 10, "execute": 30}
RATE_BUCKETS = {"/api/chat": "chat", "/api/run": "execute", "/api/demo": "execute"}
RATE_MESSAGES = {
    "chat": (
        "You have used this hour's chat quota (10 messages). Click Run Security "
        "Demo to see Foundry-Guard in action. It is free and uses no chat quota."
    ),
    "execute": "Hourly run limit reached. Please try again later.",
}
PUBLIC_DISABLED = "Disabled in public demo mode"
PUBLIC_RUN_DISABLED = (
    "Running visitor code is turned off in this public demo. Click Run Security "
    "Demo to see Foundry-Guard in action."
)


class RateLimiter:
    """In-memory sliding window per (client, bucket)."""

    MAX_KEYS = 10_000

    def __init__(self) -> None:
        self.hits: dict[tuple[str, str], deque[float]] = {}
        self.lock = threading.Lock()

    def retry_after(self, client: str, bucket: str) -> int:
        """Record a request and return 0, or the seconds to wait if over limit."""
        now = time.monotonic()
        cutoff = now - RATE_WINDOW_SECONDS
        with self.lock:
            if len(self.hits) >= self.MAX_KEYS:
                for key in [k for k, v in self.hits.items() if v[-1] <= cutoff]:
                    del self.hits[key]
                if len(self.hits) >= self.MAX_KEYS and (client, bucket) not in self.hits:
                    return RATE_WINDOW_SECONDS
            hits = self.hits.setdefault((client, bucket), deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= RATE_LIMITS[bucket]:
                return max(1, int(hits[0] - cutoff) + 1)
            hits.append(now)
            return 0


RATE_LIMITER = RateLimiter()


def _client_ip(handler: BaseHTTPRequestHandler) -> str:
    forwarded = handler.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded[:64] or str(handler.client_address[0])


def _state_lock(state: dict[str, Any]) -> Any:
    """Public visitors must not wait on each other's model calls."""
    return state["lock"] if PUBLIC_DEMO else SESSION_LOCK


HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Foundry-Code · Interactive Studio</title>
<style>
:root{color-scheme:dark;--bg:#14171c;--surface:#1b1f26;--raised:#222731;--deep:#101318;--line:#2d333e;--ink:#e8eaee;--muted:#9aa3b2;--quiet:#6f7889;--accent:#8fb4ff;--good:#7fd6a4;--bad:#f09a92;--warn:#e8c279;--mono:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{scroll-behavior:smooth}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--ink);font-size:15px;line-height:1.6;-webkit-font-smoothing:antialiased}
button,input,textarea,select{font:inherit;color:inherit}
button{cursor:pointer}
button:disabled,select:disabled{cursor:default;opacity:.45}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.top{position:sticky;top:0;z-index:5;min-height:58px;flex-wrap:wrap;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:0 20px;background:rgba(20,23,28,.92);backdrop-filter:blur(10px)}
.brand{font-weight:650;letter-spacing:-.01em;white-space:nowrap}
.brand small{margin-left:9px;color:var(--quiet);font-weight:400;font-size:12px}
.top-actions{display:flex;gap:8px;align-items:center}
.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);background:transparent;border-radius:999px;padding:6px 13px;font-size:12.5px;line-height:1.4;white-space:nowrap}
.pill:not(:disabled):hover{background:var(--raised)}
.pill.good{color:var(--good)}.pill.bad{color:var(--bad);border-color:#6d3f3c}
.pill svg{width:14px;height:14px;flex:none}
.stream{max-width:800px;margin:0 auto;padding:28px 22px 230px;display:flex;flex-direction:column;gap:28px}
.empty-state{min-height:calc(100vh - 330px);display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:22px}
.empty-state h1{margin:0;font-size:clamp(24px,4vw,32px);font-weight:600;letter-spacing:-.025em;line-height:1.25}
.empty-state p{margin:-10px 0 0;color:var(--muted);font-size:14px}
.starters{display:flex;flex-wrap:wrap;justify-content:center;gap:10px}
.starter{border:1px solid var(--line);background:var(--surface);border-radius:14px;padding:12px 16px;font-size:13.5px;max-width:240px;text-align:left;line-height:1.45}
.starter:hover{background:var(--raised);border-color:#465064}
.link{border:0;background:none;padding:0;color:var(--quiet);font-size:12.5px;text-decoration:underline;text-underline-offset:3px}
.link:hover{color:var(--ink)}
.msg.user{align-self:flex-end;max-width:85%;background:var(--raised);border-radius:18px;padding:11px 17px;white-space:pre-wrap;overflow-wrap:anywhere}
.msg.assistant{display:flex;flex-direction:column;gap:12px;min-width:0}
.prose{white-space:pre-wrap;overflow-wrap:anywhere}
.prose code{font:13px var(--mono);background:var(--raised);border-radius:5px;padding:1px 5px}
.meta{color:var(--quiet);font-size:12px}
.error-text{color:var(--bad)}
.thinking{color:var(--muted);animation:pulse 1.4s ease-in-out infinite}
@keyframes pulse{50%{opacity:.4}}
.card{border:1px solid var(--line);border-radius:14px;background:var(--surface);overflow:hidden}
.card-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:11px 15px}
.card-title{font:12.5px var(--mono)}
.badges{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.badge{font:11.5px var(--mono);border-radius:6px;padding:2px 7px;background:var(--raised);color:var(--muted);overflow-wrap:anywhere}
.badge.good{color:var(--good);background:#1d3329}.badge.bad{color:var(--bad);background:#372526}.badge.warn{color:var(--warn);background:#342d1f}
button.badge{border:0}
details{border-top:1px solid var(--line)}
summary{cursor:pointer;padding:8px 15px;font-size:12.5px;color:var(--muted);user-select:none}
pre{margin:0;padding:14px 16px;background:var(--deep);overflow:auto;max-height:420px;font:12.5px/1.65 var(--mono);tab-size:4}
.wrap{white-space:pre-wrap;overflow-wrap:anywhere}
.tk-c{color:var(--quiet);font-style:italic}.tk-s{color:#a8d8a0}.tk-k{color:#c3a6ff}.tk-n{color:#efbd84}
.diffline{display:block;min-height:1.65em}
.diffline.add{background:#1b3226;color:#b5e8c8}.diffline.remove{background:#382527;color:#f3b4ae}.diffline.hunk{color:var(--accent)}
.notices{padding:9px 15px;border-top:1px solid var(--line);color:var(--warn);font-size:12.5px}
.actions{display:flex;flex-wrap:wrap;gap:8px;padding:11px 15px;border-top:1px solid var(--line)}
.button{border:1px solid var(--line);background:var(--raised);border-radius:9px;padding:7px 13px;font-size:13px;line-height:1.4}
.button:not(:disabled):hover{filter:brightness(1.18)}
.button.primary{background:var(--ink);border-color:var(--ink);color:#14171c;font-weight:600}
.results:empty{display:none}
.results{display:flex;flex-direction:column;gap:10px;padding:0 15px 15px}
.sub{border:1px solid var(--line);border-radius:11px;padding:12px;background:#181c23;display:flex;flex-direction:column;gap:9px}
.sub.approval{border-color:#66562f}
.sub pre{border-radius:8px;max-height:300px}
.kv{display:grid;grid-template-columns:130px 1fr;gap:6px 10px;font-size:12.5px}
.kv dt{font-family:var(--mono);color:var(--muted)}.kv dd{margin:0}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.field{background:var(--deep);border:1px solid var(--line);border-radius:9px;padding:7px 11px;font-size:13px;min-width:0;flex:1}
.composer-wrap{position:fixed;left:0;right:0;bottom:0;padding:26px 16px 16px;background:linear-gradient(transparent,var(--bg) 34%);z-index:4}
.composer{position:relative;max-width:770px;margin:0 auto;border:1px solid #394150;background:var(--surface);border-radius:22px;padding:12px 12px 10px;box-shadow:0 12px 40px rgba(0,0,0,.35)}
.composer:focus-within{border-color:#55627a}
.composer textarea{display:block;width:100%;border:0;outline:0;background:transparent;resize:none;min-height:28px;max-height:200px;padding:2px 6px 8px}
.composer-bar{display:flex;flex-wrap:wrap;gap:7px;align-items:center}
.composer select{appearance:none;background:transparent;border:1px solid var(--line);border-radius:999px;padding:5px 12px;font-size:12.5px;max-width:150px}
.composer select option{background:var(--surface)}
.segmented{display:inline-flex;border:1px solid var(--line);border-radius:999px;padding:2px}
.segmented button{border:0;background:none;border-radius:999px;padding:3px 11px;font-size:12px;color:var(--muted)}
.segmented button[aria-pressed="true"]{background:var(--raised);color:var(--ink)}
.send{margin-left:auto;width:34px;height:34px;border-radius:50%;border:0;background:var(--ink);color:#14171c;font-size:17px;font-weight:700;line-height:1}
.popover{position:absolute;bottom:calc(100% + 8px);left:12px;right:12px;max-width:420px;border:1px solid #394150;background:var(--surface);border-radius:14px;padding:14px;box-shadow:0 14px 44px rgba(0,0,0,.45);display:flex;flex-direction:column;gap:10px}
.chip{display:inline-flex;gap:6px;align-items:center;font:11.5px var(--mono);background:var(--raised);border-radius:7px;padding:3px 8px;overflow-wrap:anywhere}
.chip button{border:0;background:none;color:var(--muted);padding:0 2px}
.backdrop{position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:8}
.drawer{position:fixed;top:0;right:0;bottom:0;width:min(440px,100%);z-index:9;background:var(--surface);border-left:1px solid var(--line);overflow:auto;padding:18px 20px 40px;transform:translateX(100%);visibility:hidden;transition:transform .22s ease,visibility .22s}
.drawer.open{transform:none;visibility:visible}
.drawer h2{font-size:14px;margin:26px 0 10px}
.drawer-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.drawer-head h2{margin:0;font-size:16px}
.metrics{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:16px}
.metric{border:1px solid var(--line);border-radius:10px;padding:9px 12px}
.metric span{display:block;color:var(--quiet);font-size:11.5px}.metric strong{font:15px var(--mono);font-weight:600}
.list{display:flex;flex-direction:column;gap:8px}
.item{border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:12.5px;display:flex;flex-direction:column;gap:6px;overflow-wrap:anywhere}
.item-head{display:flex;justify-content:space-between;gap:8px;font-weight:600}
.toast{position:fixed;top:68px;left:50%;transform:translateX(-50%);z-index:12;background:var(--raised);border:1px solid #465064;border-radius:10px;padding:9px 15px;font-size:13px;max-width:calc(100vw - 24px)}
.toast.error{border-color:#80504b;color:var(--bad)}
@media(max-width:600px){.top{padding:8px 10px}.top-actions{flex-wrap:wrap;gap:6px}.brand small,.wide-only{display:none}.pill{padding:5px 10px;font-size:11.5px}.stream{padding:18px 14px 250px}.kv{grid-template-columns:1fr}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}.drawer{transition:none}.thinking{animation:none}}
</style>
</head>
<body>
<header class="top">
  <div class="brand">Foundry-Code<small>Interactive Studio</small></div>
  <div class="top-actions">
    <span class="pill" id="sandbox-pill" hidden>Public Sandbox (Read-Only)</span>
    <button class="pill" id="status-pill" type="button" aria-haspopup="dialog" aria-controls="drawer" aria-expanded="false">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 3l8 3v5c0 5-3.500 8.500-8 10-4.500-1.500-8-5-8-10V6z"/></svg>
      <span id="status-text">Connecting…</span>
    </button>
    <button class="pill" id="demo" type="button" title="Run fixed security demo"><span>Run <span class="wide-only">Security </span>Demo</span></button>
  </div>
</header>

<main class="stream" id="stream" aria-live="polite">
  <section class="empty-state" id="empty">
    <h1>What would you like to build safely today?</h1>
    <p>Code is checked against your rules, and nothing runs until you ask.</p>
    <div class="starters">
      <button class="starter" type="button" data-prompt="Write a Python script that summarizes a CSV file: row count, columns, and missing values per column.">Summarize a CSV file and find missing values</button>
      <button class="starter" type="button" data-prompt="Write a Python script that reports disk usage for the current folder in a readable table.">Report disk usage in a readable table</button>
      <button class="starter" type="button" data-prompt="How does Foundry-Guard style deny-by-default security protect generated scripts? Explain briefly.">Explain deny-by-default script security</button>
    </div>
    <button class="link" id="show-working" type="button" hidden>Open workspace_script.py · working copy</button>
  </section>
</main>

<div class="composer-wrap">
  <form class="composer" id="chat-form">
    <div class="popover" id="spec-popover" hidden>
      <strong>/spec rules</strong>
      <div class="row"><input class="field" id="spec-rule" maxlength="500" placeholder="max_lines:200 or def:main" aria-label="New specification rule"><button class="button" id="spec-add" type="button">Add</button></div>
      <div class="row"><button class="link" type="button" data-rule="max_lines:200">max_lines:200</button><button class="link" type="button" data-rule="def:main">def:main</button></div>
      <div class="row" id="specs"></div>
      <button class="link" id="clear-specs" type="button">Clear all rules</button>
    </div>
    <textarea id="message" rows="1" maxlength="12000" placeholder="Ask a question or describe a Python script…" aria-label="Message" title="Enter to send, Shift+Enter for a new line"></textarea>
    <div class="composer-bar">
      <select id="model" aria-label="Model"></select>
      <div class="segmented" role="group" aria-label="Mode">
        <button type="button" data-mode="auto" aria-pressed="true">Auto / Code</button>
        <button type="button" data-mode="plan" aria-pressed="false">Multi-Step /plan</button>
      </div>
      <button class="pill" id="spec-toggle" type="button" aria-expanded="false" aria-controls="spec-popover">+ Spec</button>
      <button class="send" id="send" type="submit" aria-label="Send">↑</button>
    </div>
  </form>
</div>

<div class="backdrop" id="backdrop" hidden></div>
<aside class="drawer" id="drawer" role="dialog" aria-modal="true" aria-label="Governance and audit">
  <div class="drawer-head"><h2>Governance &amp; audit</h2><div class="row"><button class="button" id="refresh" type="button">Refresh</button><button class="button" id="drawer-close" type="button" aria-label="Close drawer">✕</button></div></div>
  <div class="metrics">
    <div class="metric"><span>Audit chain</span><strong id="chain">—</strong></div>
    <div class="metric"><span>Governed runs</span><strong id="runs">0</strong></div>
    <div class="metric"><span>Blocked events</span><strong id="blocked">0</strong></div>
    <div class="metric"><span>Active passports</span><strong id="policy-count">0</strong></div>
    <div class="metric"><span>Session tokens</span><strong id="tokens">0</strong></div>
    <div class="metric"><span>Session cost</span><strong id="cost">$0.00</strong></div>
  </div>
  <p class="error-text" id="notice" role="status"></p>
  <h2>Tool capability matrix</h2><div class="list" id="policies"></div>
  <h2>Audit stream</h2><div class="list" id="audit"></div>
  <h2>Alert telemetry</h2><div class="list" id="alerts"></div>
</aside>
<div class="toast" id="toast" role="status" aria-live="polite" hidden></div>

<script>
(() => {
"use strict";
const $ = (id) => document.getElementById(id);
const state = {mode: "auto", busy: false, card: null, status: null, toastTimer: 0};
const fmt = (value) => Number(value || 0).toLocaleString();

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function button(label, className, action) {
  const node = el("button", className, label);
  node.type = "button";
  if (action) node.addEventListener("click", action);
  return node;
}
function toast(message, error) {
  const node = $("toast");
  node.textContent = message;
  node.className = "toast" + (error ? " error" : "");
  node.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => { node.hidden = true; }, 4000);
}
async function api(path, body) {
  const options = {cache: "no-store"};
  if (body !== undefined) {
    options.method = "POST";
    options.headers = {"Content-Type": "application/json"};
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  let result = {};
  try { result = await response.json(); } catch (_) {}
  if (!response.ok) throw new Error(result.error || "Request failed (" + response.status + ")");
  return result;
}
const scrollDown = () => window.scrollTo({top: document.body.scrollHeight});

/* One request at a time: a run, save or new prompt must not overlap. */
async function exclusive(task) {
  if (state.busy) { toast("Wait for the current action to finish."); return; }
  state.busy = true;
  $("send").disabled = $("demo").disabled = true;
  try { await task(); }
  catch (error) { toast(error.message, true); }
  finally {
    state.busy = false;
    $("send").disabled = $("demo").disabled = false;
    await refresh();
  }
}

/* Rendering. All model and ledger text is inserted with textContent only. */
const PYTHON_TOKENS = /(#.*$)|("{3}[\s\S]*?"{3}|'{3}[\s\S]*?'{3}|[rRbBfFuU]{0,2}"(?:\\.|[^"\\\n])*"|[rRbBfFuU]{0,2}'(?:\\.|[^'\\\n])*')|\b(False|None|True|and|as|assert|async|await|break|class|continue|def|del|elif|else|except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield)\b|\b(\d+(?:\.\d+)?)\b/gm;
function highlight(source) {
  const pre = el("pre");
  let last = 0;
  for (const match of source.matchAll(PYTHON_TOKENS)) {
    pre.append(source.slice(last, match.index));
    const kind = match[1] ? "c" : match[2] ? "s" : match[3] ? "k" : "n";
    pre.append(el("span", "tk-" + kind, match[0]));
    last = match.index + match[0].length;
  }
  pre.append(source.slice(last));
  return pre;
}
function richText(content) {
  const fragment = document.createDocumentFragment();
  String(content).split(/```/).forEach((part, index) => {
    if (index % 2) {
      const card = el("div", "card");
      card.append(highlight(part.replace(/^[\w+-]*\n/, "").replace(/\n$/, "")));
      fragment.append(card);
    } else if (part.trim()) {
      const block = el("div", "prose");
      part.trim().split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/).forEach((piece) => {
        if (/^`.+`$/.test(piece)) block.append(el("code", "", piece.slice(1, -1)));
        else if (/^\*\*.+\*\*$/.test(piece)) block.append(el("strong", "", piece.slice(2, -2)));
        else block.append(piece);
      });
      fragment.append(block);
    }
  });
  return fragment;
}
function addMessage(role) {
  $("empty").hidden = true;
  const node = el("div", "msg " + role);
  $("stream").append(node);
  scrollDown();
  return node;
}
function section(title, content, open) {
  const details = el("details");
  details.open = open;
  details.append(el("summary", "", title), content);
  return details;
}
function diffBlock(diff) {
  const pre = el("pre");
  String(diff || "").split("\n").filter(Boolean).forEach((line) => {
    let kind = "";
    if (line.startsWith("+") && !line.startsWith("+++")) kind = "add";
    else if (line.startsWith("-") && !line.startsWith("---")) kind = "remove";
    else if (line.startsWith("@@")) kind = "hunk";
    pre.append(el("span", "diffline " + kind, line));
  });
  if (!pre.childNodes.length) pre.textContent = "No changes.";
  return pre;
}
function retireCard() {
  if (!state.card) return;
  state.card.buttons.forEach((node) => { node.disabled = true; });
  state.card.results.replaceChildren();
  state.card.badges.append(el("span", "badge warn", "Superseded"));
  state.card = null;
}
function codeCard(host, data) {
  retireCard();
  const card = el("div", "card");
  const head = el("div", "card-head"), badges = el("div", "badges");
  head.append(el("span", "card-title", "workspace_script.py · working copy"), badges);
  if (data.added_lines !== undefined) {
    badges.append(el("span", "badge good", "+" + data.added_lines + " added"), el("span", "badge bad", "−" + data.removed_lines + " removed"));
  }
  const lines = data.line_count !== undefined ? data.line_count : data.code.replace(/\n$/, "").split("\n").length;
  badges.append(el("span", "badge", lines + " lines"));
  card.append(head, section("Code", highlight(data.code), true));
  if (data.diff !== undefined) card.append(section("Unified diff", diffBlock(data.diff), false));
  const warnings = data.token_guard_warnings || [];
  if (warnings.length) {
    const notices = el("div", "notices");
    warnings.forEach((warning) => notices.append(el("div", "", warning.startsWith("[Token Guard]") ? warning : "[Token Guard] " + warning)));
    card.append(notices);
  }
  const results = el("div", "results");
  const current = {code: data.code, badges, results, buttons: []};
  current.buttons = [
    button("Run Safely", "button primary", () => exclusive(() => runCode(current))),
    button("Save", "button", () => showSave(current)),
    button("Undo", "button", () => showUndo(current)),
  ];
  const actions = el("div", "actions");
  const mode = state.status || {};
  if (mode.public_demo) {
    current.buttons = current.buttons.slice(0, 1);
    if (!mode.run_enabled) {
      current.buttons[0].disabled = true;
      current.buttons[0].title = "Running visitor code is turned off in this public demo.";
    }
  }
  actions.append(...current.buttons);
  if (mode.public_demo && !mode.run_enabled) actions.append(el("span", "meta", "Running visitor code is off here. Try Run Security Demo."));
  card.append(actions, results);
  host.append(card);
  state.card = current;
  scrollDown();
}
/* The server acts on the current working copy, so refuse if it moved on. */
async function ensureCurrent(card) {
  const status = await api("/api/status");
  if (status.working_code !== card.code) {
    retireCard();
    codeCard(addMessage("assistant"), {code: status.working_code || ""});
    throw new Error("The working copy changed. Review the latest version below.");
  }
}
function panel(card, className) {
  const node = el("div", "sub " + (className || ""));
  card.results.replaceChildren(node);
  return node;
}
function receipt(digest) {
  const node = button("SHA-256 " + String(digest).slice(0, 16) + "…", "badge", async () => {
    try { await navigator.clipboard.writeText(digest); toast("Full SHA-256 copied."); }
    catch (_) { toast(digest); }
  });
  node.title = digest;
  return node;
}

/* Run */
async function runCode(card) {
  await ensureCurrent(card);
  panel(card).append(el("span", "thinking", "Checking the capability passport…"));
  try {
    const result = await api("/api/run", {});
    result.approval_required ? showApproval(card, result) : showRun(card, result);
  } catch (error) {
    panel(card).append(el("span", "error-text wrap", error.message));
  }
}
function showApproval(card, request) {
  const box = panel(card, "approval");
  box.append(el("strong", "", "Capability approval needed"));
  if (request.error) box.append(el("span", "error-text", request.error));
  const list = el("dl", "kv"), passport = request.passport || {};
  ["domains", "write_paths", "allow_subprocess"].forEach((key) => {
    const value = passport[key];
    const shown = Array.isArray(value) ? (value.join(", ") || "none") : String(Boolean(value));
    list.append(el("dt", "", key), el("dd", "wrap", shown));
  });
  box.append(list, el("span", "meta", "Approve & Run saves this passport for " + request.script + "; later runs use it without asking. Run Deny-All uses the default policy and saves nothing."));
  const decide = (approve) => exclusive(async () => {
    await ensureCurrent(card);
    panel(card).append(el("span", "thinking", "Running…"));
    try {
      const result = await api("/api/run", {approve_passport: approve, script_sha256: request.script_sha256});
      result.approval_required ? showApproval(card, result) : showRun(card, result);
    } catch (error) {
      panel(card).append(el("span", "error-text wrap", error.message));
    }
  });
  const row = el("div", "row");
  row.append(button("Approve & Run", "button primary", () => decide(true)), button("Run Deny-All", "button", () => decide(false)));
  box.append(row);
  scrollDown();
}
function showRun(card, result) {
  const box = panel(card), row = el("div", "badges");
  row.append(el("span", "badge " + (result.returncode === 0 ? "good" : "bad"), "exit " + result.returncode), el("span", "badge", "policy: " + result.policy_profile), receipt(result.receipt));
  box.append(row, el("pre", "wrap", result.output || "(no output)"));
  scrollDown();
}

/* Save and undo */
function showSave(card) {
  const box = panel(card), row = el("div", "row");
  const input = el("input", "field");
  input.value = "solution.py";
  input.maxLength = 500;
  input.setAttribute("aria-label", "Workspace save filename");
  const submit = () => exclusive(async () => {
    const filename = input.value.trim();
    if (!filename) throw new Error("Enter a workspace filename.");
    await ensureCurrent(card);
    const result = await api("/api/save", {filename});
    result.overwrite_required ? showOverwrite(card, filename, result) : showSaved(card, result);
  });
  input.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); submit(); } });
  row.append(input, button("Save file", "button primary", submit));
  box.append(el("span", "meta", "Save inside the workspace as"), row);
  input.focus();
}
function showOverwrite(card, filename, info) {
  const box = panel(card, "approval"), row = el("div", "row");
  box.append(el("strong", "", info.filename + " already exists"), el("span", "meta", "A backup is created before it is replaced."), receipt(info.current_sha256));
  row.append(
    button("Back up and overwrite", "button primary", () => exclusive(async () => {
      await ensureCurrent(card);
      showSaved(card, await api("/api/save", {filename, approve_overwrite: true, expected_sha256: info.current_sha256}));
    })),
    button("Cancel", "button", () => card.results.replaceChildren())
  );
  box.append(row);
}
function showSaved(card, result) {
  const box = panel(card), row = el("div", "badges");
  row.append(el("span", "badge good", "Saved " + result.filename));
  if (result.backup) row.append(el("span", "badge", "backup " + result.backup));
  row.append(receipt(result.sha256));
  box.append(row);
}
function showUndo(card) {
  const box = panel(card), row = el("div", "row");
  row.append(
    button("Restore backup", "button primary", () => exclusive(async () => {
      const result = await api("/api/undo", {});
      const status = await api("/api/status");
      const host = addMessage("assistant");
      const badges = el("div", "badges");
      badges.append(el("span", "badge good", "Restored " + result.filename), receipt(result.sha256));
      host.append(badges);
      codeCard(host, {code: status.working_code || ""});
    })),
    button("Cancel", "button", () => card.results.replaceChildren())
  );
  box.append(el("span", "meta", "Restore the latest saved file from its backup?"), row);
}

/* Chat */
function send(text) {
  let message = text.trim(), mode = state.mode;
  if (!message) return;
  const spec = message.match(/^\/spec\s+([\s\S]+)$/i);
  if (spec) { changeSpec({action: "add", rule: spec[1].trim()}).then((ok) => { if (ok) resetInput(); }); return; }
  const plan = message.match(/^\/plan(?:\s+([\s\S]*))?$/i);
  if (plan) { mode = "plan"; message = (plan[1] || "").trim(); if (!message) return toast("Add a goal after /plan.", true); }
  exclusive(async () => {
    closeSpec();
    addMessage("user").textContent = text.trim();
    resetInput();
    const reply = addMessage("assistant");
    reply.append(el("span", "thinking", mode === "plan" ? "Planning and building step by step…" : "Thinking…"));
    try {
      const result = await api("/api/chat", {message, mode});
      reply.replaceChildren();
      if (result.plan) {
        const list = el("ol");
        result.plan.forEach((step) => list.append(el("li", "", step)));
        reply.append(el("strong", "", "Completed plan"), list);
      }
      if (result.code !== undefined) {
        if (!result.plan) reply.append(el("div", "", "Here’s the script. It passed your active rules and is ready to review."));
        codeCard(reply, result);
      } else {
        reply.append(richText(result.reply || "The assistant returned no text."));
      }
      const usage = result.turn_usage || {};
      const tokens = usage.input_tokens == null ? "" : " · " + fmt(usage.input_tokens) + " in / " + fmt(usage.output_tokens) + " out";
      reply.append(el("div", "meta", (result.model || "") + tokens));
    } catch (error) {
      reply.replaceChildren(el("div", "error-text wrap", error.message));
      if (!$("message").value) { $("message").value = text; grow(); }
    }
    scrollDown();
  });
}
function grow() {
  const input = $("message");
  input.style.height = "auto";
  input.style.height = Math.min(input.scrollHeight, 200) + "px";
}
function resetInput() { $("message").value = ""; grow(); }

/* Specs and model */
async function changeSpec(body) {
  try { await api("/api/spec", body); await refresh(); return true; }
  catch (error) { toast(error.message, true); return false; }
}
function closeSpec() { $("spec-popover").hidden = true; $("spec-toggle").setAttribute("aria-expanded", "false"); }
function renderStudio(studio) {
  if (!studio) return;
  const available = {};
  (studio.available_models || []).forEach((entry) => { available[entry.provider] = entry.models; });
  const select = $("model");
  select.replaceChildren();
  [["Gemini", "gemini", "gemini"], ["Groq", "groq", "groq"], ["Qwen", "openrouter", "qwen"], ["Ollama", "ollama", "ollama"], ["Custom", "openai", "openai"]].forEach(([label, provider, alias]) => {
    if (alias === "openai" && !available.openai) return;
    const option = el("option", "", available[provider] ? label : label + " (not set up)");
    option.value = alias;
    option.disabled = !available[provider];
    option.selected = studio.provider === provider;
    select.append(option);
  });
  select.title = studio.provider + ":" + studio.model;
  const specs = studio.specs || [];
  $("spec-toggle").textContent = specs.length ? "+ Spec · " + specs.length : "+ Spec";
  $("specs").replaceChildren(...specs.map((rule) => {
    const chip = el("span", "chip", rule);
    const remove = button("×", "", () => changeSpec({action: "remove", rule}));
    remove.setAttribute("aria-label", "Remove " + rule);
    chip.append(remove);
    return chip;
  }));
  if (!specs.length) $("specs").append(el("span", "meta", "No active rules"));
  $("clear-specs").hidden = !specs.length;
}

/* Governance drawer */
function fill(id, items, empty) {
  $(id).replaceChildren(...(items.length ? items : [el("div", "meta", empty)]));
}
function item(title, tag, lines) {
  const node = el("div", "item"), head = el("div", "item-head");
  head.append(el("span", "", title));
  if (tag) head.append(tag);
  node.append(head, ...lines);
  return node;
}
function renderStatus(data) {
  const audit = data.audit || {}, counts = data.counts || {}, usage = (data.studio || {}).usage || {};
  const cost = usage.session_cost || "$0.00";
  $("status-text").textContent = (audit.valid ? "Chain Verified" : "Chain Invalid") + " · " + cost;
  $("status-pill").className = "pill " + (audit.valid ? "good" : "bad");
  $("chain").textContent = audit.valid ? "Verified" : "Invalid";
  $("runs").textContent = fmt(counts.governed_executions);
  $("blocked").textContent = fmt(counts.blocked_events);
  $("policy-count").textContent = fmt(counts.active_policies);
  $("tokens").textContent = fmt(usage.total_tokens);
  $("cost").textContent = cost;
  $("notice").textContent = (data.errors || []).join(" · ");
  fill("policies", Object.entries(data.policies || {}).map(([name, policy]) => {
    const list = el("dl", "kv");
    [["domains", (policy.domains || []).join(", ") || "none"], ["write_paths", (policy.write_paths || []).join(", ") || "none"], ["allow_subprocess", String(Boolean(policy.allow_subprocess))]].forEach(([key, value]) => list.append(el("dt", "", key), el("dd", "", value)));
    return item(name, name === "default" ? el("span", "badge warn", "deny by default") : null, [list]);
  }), "No policy entries available.");
  fill("audit", (audit.recent || []).map((row) => item(row.event || "unknown",
    row.exit_code == null ? null : el("span", "badge " + (row.exit_code === 0 ? "good" : "bad"), "exit " + row.exit_code),
    [el("span", "meta", [row.script, row.timestamp_utc].filter(Boolean).join(" · "))].concat(row.entry_hash ? [receipt(row.entry_hash)] : []))), "No audit records yet.");
  fill("alerts", ((data.alerts || {}).rows || []).map((row) => item(row.coin + " · " + row.signal_type, null,
    [el("span", "meta", "funding " + row.ann_funding + " · " + row.timestamp_utc)])), "No alerts in hl_funding.db.");
  renderStudio(data.studio);
  $("sandbox-pill").hidden = !data.public_demo;
  $("show-working").hidden = !data.working_code;
}
async function refresh() {
  try { state.status = await api("/api/status"); renderStatus(state.status); }
  catch (error) {
    $("status-text").textContent = "Offline";
    $("status-pill").className = "pill bad";
    $("notice").textContent = error.message;
  }
}
function setDrawer(open) {
  $("drawer").classList.toggle("open", open);
  $("backdrop").hidden = !open;
  $("status-pill").setAttribute("aria-expanded", String(open));
  if (open) { refresh(); $("drawer-close").focus(); } else $("status-pill").focus();
}

$("status-pill").addEventListener("click", () => setDrawer(true));
$("drawer-close").addEventListener("click", () => setDrawer(false));
$("backdrop").addEventListener("click", () => setDrawer(false));
$("refresh").addEventListener("click", refresh);
$("demo").addEventListener("click", () => exclusive(async () => {
  const host = addMessage("assistant");
  host.append(el("span", "thinking", "Running the fixed security demo…"));
  try {
    const result = await api("/api/demo", {});
    const card = el("div", "card"), head = el("div", "card-head");
    head.append(el("span", "card-title", "Security demo"), el("span", "badge " + (result.returncode === 0 ? "good" : "bad"), result.timed_out ? "timed out" : "exit " + result.returncode));
    card.append(head, el("pre", "wrap", result.output || result.error || "(no output)"));
    host.replaceChildren(card);
  } catch (error) {
    host.replaceChildren(el("div", "error-text wrap", error.message));
  }
  scrollDown();
}));
$("show-working").addEventListener("click", () => {
  const code = (state.status || {}).working_code;
  if (code) codeCard(addMessage("assistant"), {code});
});
document.querySelectorAll("[data-prompt]").forEach((node) => node.addEventListener("click", () => send(node.dataset.prompt)));
document.querySelectorAll("[data-mode]").forEach((node) => node.addEventListener("click", () => {
  state.mode = node.dataset.mode;
  document.querySelectorAll("[data-mode]").forEach((other) => other.setAttribute("aria-pressed", String(other === node)));
}));
$("model").addEventListener("change", () => exclusive(async () => {
  await api("/api/model", {selection: $("model").value});
  toast("Model updated.");
}));
$("spec-toggle").addEventListener("click", () => {
  const open = $("spec-popover").hidden;
  $("spec-popover").hidden = !open;
  $("spec-toggle").setAttribute("aria-expanded", String(open));
  if (open) $("spec-rule").focus();
});
const addRule = async (rule) => { if (rule && await changeSpec({action: "add", rule})) $("spec-rule").value = ""; };
$("spec-add").addEventListener("click", () => addRule($("spec-rule").value.trim()));
$("spec-rule").addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); addRule($("spec-rule").value.trim()); } });
document.querySelectorAll("[data-rule]").forEach((node) => node.addEventListener("click", () => addRule(node.dataset.rule)));
$("clear-specs").addEventListener("click", () => changeSpec({action: "clear"}));
$("chat-form").addEventListener("submit", (event) => { event.preventDefault(); if (!state.busy) send($("message").value); });
$("message").addEventListener("input", grow);
$("message").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) { event.preventDefault(); $("chat-form").requestSubmit(); }
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  closeSpec();
  if ($("drawer").classList.contains("open")) setDrawer(false);
});
refresh();
})();
</script>
</body>
</html>
"""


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
        with AUDIT_LOCK:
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
            script_path, working_code = Path(main.SCRIPT_PATH), ""
            if PUBLIC_DEMO:
                while len(SESSION_STATES) >= MAX_PUBLIC_SESSIONS:
                    del SESSION_STATES[next(iter(SESSION_STATES))]
            else:
                try:
                    script_path, working_code = _read_working_script()
                except main.AssistantError:
                    pass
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
                "lock": threading.RLock(),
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


def _baseline(state: dict[str, Any]) -> tuple[Path, str]:
    if PUBLIC_DEMO:
        return Path(main.SCRIPT_PATH), state["working_code"]
    return _read_working_script()


def _store_candidate(
    state: dict[str, Any], before_path: Path, before: str, code: str
) -> dict[str, Any]:
    """Save a validated candidate as the working copy and describe the change."""
    if not PUBLIC_DEMO:
        main._save_code(code)
    diff, added, removed = main._render_unified_diff(
        before, code, before_path.name, before_path.name
    )
    state["working_code"] = code
    return {
        "code": code,
        "diff": diff,
        "added_lines": added,
        "removed_lines": removed,
        "line_count": main.source_line_count(code),
        "token_guard_warnings": main.token_guard_warnings(code),
    }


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
    # Any domain (including custom ones) is fine over HTTPS. Plain HTTP stays
    # limited to loopback, which also blocks DNS rebinding of a local server.
    if scheme != "https" and hostname not in {"127.0.0.1", "localhost", "::1"}:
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
        if not origin_host:
            return False
        default_port = 443 if parsed.scheme == "https" else 80
        # Browsers cannot set X-Forwarded-Host cross-origin without a CORS
        # preflight, which this server never approves.
        forwarded = handler.headers.get("X-Forwarded-Host", "").split(",")[0]
        for host in (handler.headers.get("Host", ""), forwarded.strip()):
            host_parts = _allowed_origin_host(host, parsed.scheme)
            if host_parts is None:
                continue
            host_name, host_port = host_parts
            if (origin_host, origin_port or default_port) == (
                host_name, host_port or default_port
            ):
                return True
        return False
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
        retry_after = getattr(self, "_retry_after", None)
        if retry_after:
            self.send_header("Retry-After", str(retry_after))
        session_cookie = getattr(self, "_studio_session_cookie", None)
        if session_cookie:
            secure = (
                "; Secure"
                if self.headers.get("X-Forwarded-Proto") == "https"
                or (_allowed_origin_host(self.headers.get("Host", ""), "https")
                    or ("",))[0].endswith((".replit.dev", ".replit.app", ".repl.co"))
                else ""
            )
            self.send_header(
                "Set-Cookie",
                f"{SESSION_COOKIE}={session_cookie}; Path=/; HttpOnly; SameSite=Strict{secure}",
            )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        if PUBLIC_DEMO and isinstance(payload.get("error"), str):
            payload["error"] = main.redact_sensitive_output(payload["error"])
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
            with nullcontext() if PUBLIC_DEMO else SESSION_LOCK:
                payload = get_status()
                payload["public_demo"] = PUBLIC_DEMO
                payload["run_enabled"] = not PUBLIC_DEMO or PUBLIC_RUN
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
        if mode not in {"chat", "code", "auto", "plan"}:
            raise ValueError("Mode must be chat, code, auto, or plan.")
        prompt = message.strip()
        if mode == "auto":
            is_code, prompt = main.classify_request(prompt)
            if not prompt:
                raise ValueError("Describe what you want after /code.")
            mode = "code" if is_code else "chat"

        state = _session_state(self)
        with _state_lock(state):
            assistant = state["assistant"]
            assistant.ensure_configured()
            state["mode"] = mode
            try:
                if mode == "plan":
                    self._plan(state, assistant, prompt)
                    return
                completion = assistant.respond(prompt, is_code=(mode == "code"))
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
                    before_path, before = _baseline(state)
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
                    if assistant.messages and assistant.messages[-1]["role"] == "assistant":
                        response["reply"] = assistant.messages[-1]["content"]
                    response.update(
                        _store_candidate(state, before_path, before, compliant)
                    )
                response["usage"] = _assistant_payload(assistant, mode)["usage"]
                self._json(200, response)
            except main.AssistantError as error:
                self._json(502, {"error": str(error)})

    def _plan(
        self,
        state: dict[str, Any],
        assistant: main.CodingAssistant,
        goal: str,
    ) -> None:
        """Run the CLI's bounded planner; only the finished script is saved."""
        before_path, before = _baseline(state)
        steps = main._request_plan(assistant, goal)
        current = before
        for index, step in enumerate(steps, 1):
            completion = assistant.respond(
                "Implement this milestone as a complete Python program in exactly "
                "one ```python code block, with no prose. Preserve existing "
                "functionality and build only this milestone onto the current "
                "script. Active /spec rules are mandatory requirements.\n\n"
                f"Overall goal:\n{goal}\n\n"
                f"Milestone {index} of {len(steps)}:\n{step}\n\n"
                f"Current working script:\n```python\n{current}```",
                is_code=True,
            )
            validated = main._validate_plan_candidate(
                assistant,
                main.extract_code(completion.text),
                final_step=index == len(steps),
            )
            if validated is None:
                self._json(422, {
                    "error": (
                        f"Plan step {index} of {len(steps)} did not pass validation. "
                        "The working script was not changed."
                    ),
                })
                return
            current = validated
        if len(current) > 100_000:
            self._json(413, {"error": "The generated script is too large."})
            return
        response = _store_candidate(state, before_path, before, current)
        response.update({
            "mode": "plan",
            "plan": steps,
            "model": f"{assistant.provider}:{assistant.model}",
            "usage": _assistant_payload(assistant, "plan")["usage"],
        })
        self._json(200, response)

    def _select_model(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"selection"})
        selection = payload.get("selection")
        if not isinstance(selection, str) or not selection.strip() or len(selection) > 300:
            raise ValueError("A valid model selection is required.")
        state = _session_state(self)
        with _state_lock(state):
            state["assistant"].select_model(selection)
            self._json(200, {"studio": _assistant_payload(
                state["assistant"], state["mode"]
            )})

    def _spec(self, payload: dict[str, Any]) -> None:
        _only_fields(payload, {"action", "rule"})
        action = payload.get("action")
        state = _session_state(self)
        with _state_lock(state):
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
        if PUBLIC_DEMO:
            self._run_public(state)
            return
        with _state_lock(state):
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

    def _run_public(self, state: dict[str, Any]) -> None:
        """Run the visitor's session code under a fixed deny-all policy.

        Approval fields are ignored and policies.json is never read or written.
        """
        with _state_lock(state):
            code = state["working_code"]
            if not code.strip():
                raise main.AssistantError("Generate working code before running it.")
            path = Path(main.WORKSPACE_DIR) / f".public_run_{secrets.token_hex(8)}.py"
            data = code.encode("utf-8")
            try:
                path.write_bytes(data)
                result = main._run_guarded_script(
                    path, [], (), "tool_execution", "default",
                    {"domains": [], "write_paths": [], "allow_subprocess": False},
                )
            finally:
                path.unlink(missing_ok=True)
            output = "\n".join(
                part for part in (result.stdout or "", result.stderr or "") if part
            )[-MAX_DEMO_OUTPUT_CHARS:]
            self._json(200, {
                "approval_required": False,
                "returncode": result.returncode,
                "output": output,
                "receipt": hashlib.sha256(data).hexdigest(),
                "policy_profile": "default",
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
        if PUBLIC_DEMO:
            if self.path in {"/api/save", "/api/undo"}:
                self._json(403, {"error": PUBLIC_DISABLED})
                return
            if self.path == "/api/run" and not PUBLIC_RUN:
                self._json(403, {"error": PUBLIC_RUN_DISABLED})
                return
            bucket = RATE_BUCKETS.get(self.path)
            if bucket:
                wait = RATE_LIMITER.retry_after(_client_ip(self), bucket)
                if wait:
                    self._retry_after = wait
                    self._json(429, {"error": RATE_MESSAGES[bucket]})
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


def _harden_public_process() -> None:
    """Stop child scripts reading this process's memory or environment in /proc."""
    try:
        failed = ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 0
    except (OSError, AttributeError):
        failed = True
    if failed and PUBLIC_RUN:
        raise SystemExit("Cannot protect server secrets; refusing to enable public Run.")


def _serialize_audit_writes() -> None:
    """Concurrent visitors must not fork the hash chain."""
    append = main._append_audit_entry
    if getattr(append, "_serialized", False):
        return

    def locked_append(*args: Any, **kwargs: Any) -> Any:
        with AUDIT_LOCK:
            return append(*args, **kwargs)

    locked_append._serialized = True
    main._append_audit_entry = locked_append


def main_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local Foundry-Code interactive studio.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    parser.add_argument("--port", type=int, default=5000, help="HTTP port (default: 5000)")
    parser.add_argument(
        "--public-demo", action="store_true",
        help="Read-only, rate-limited mode for a public deployment",
    )
    args = parser.parse_args(argv)
    global PUBLIC_DEMO
    PUBLIC_DEMO = PUBLIC_DEMO or args.public_demo
    if PUBLIC_DEMO:
        _harden_public_process()
        _serialize_audit_writes()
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
