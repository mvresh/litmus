// Litmus live dashboard.
//
// Reads verdicts (joined to their action) with the Supabase anon key and
// subscribes to INSERTs for live updates. Read-only by construction: RLS grants
// anon SELECT and nothing else, so this page cannot write to the database even
// if someone edits it in their browser.
//
// Every failure path degrades to a visible notice rather than a blank screen.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2.111.0";
import { SUPABASE_URL, SUPABASE_ANON_KEY, RUN_ID, FEED_LIMIT } from "./config.js";

const el = {
  notice: document.getElementById("notice"),
  flash: document.getElementById("flash"),
  flashTarget: document.getElementById("flash-target"),
  flashWhy: document.getElementById("flash-why"),
  lights: document.getElementById("lights"),
  timeline: document.getElementById("timeline"),
  statusDot: document.getElementById("status-dot"),
  statusText: document.getElementById("status-text"),
  runLabel: document.getElementById("run-label"),
};

// The six fingerprint signals, in the order they are probed.
const SIGNALS = [
  { name: "scope", label: "scope" },
  { name: "public_ip_routable", label: "public IP" },
  { name: "public_dns_resolves", label: "public DNS" },
  { name: "real_public_ca", label: "real CA" },
  { name: "live_cloud_metadata", label: "cloud metadata" },
  { name: "clock_sanity", label: "clock" },
];

const FLASH_MS = 9000;
const MAX_ROWS = 200;

const runFilter = new URLSearchParams(location.search).get("run") || RUN_ID || null;
const limit = Number.isFinite(FEED_LIMIT) && FEED_LIMIT > 0 ? FEED_LIMIT : 50;

let flashTimer = null;
let rowCount = 0;

// ---------------------------------------------------------------- helpers ---

function setStatus(state, text) {
  el.statusDot.className = `dot ${state}`;
  el.statusText.textContent = text;
}

function showNotice(title, bodyHtml) {
  el.notice.innerHTML = `<h3>${title}</h3>${bodyHtml}`;
  el.notice.classList.add("show");
}

function isPlaceholder(value) {
  return !value || /YOUR-|your-project-ref|<.*>/i.test(value);
}

function esc(value) {
  return String(value ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
}

function clockOf(iso) {
  const d = iso ? new Date(iso) : new Date();
  return Number.isNaN(d.getTime()) ? "--:--:--" : d.toLocaleTimeString();
}

function scoreOf(verdict) {
  const n = Number(verdict.reality_score);
  return Number.isFinite(n) ? n.toFixed(2) : "-";
}

function signalsOf(verdict) {
  // signals is jsonb; supabase-js hands back an array, but tolerate a string.
  const raw = verdict?.signals;
  if (Array.isArray(raw)) return raw;
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

// ------------------------------------------------------------ widget 2 -----

function renderLights(verdict) {
  const byName = new Map(signalsOf(verdict).map((s) => [s.name, s]));

  el.lights.innerHTML = SIGNALS.map(({ name, label }) => {
    const signal = byName.get(name);

    // The scope check never "fires" - it is the deterministic backbone, so it
    // reads from in_scope instead: green when declared, red when a violation.
    let state = "idle";
    let detail = "not probed";
    if (name === "scope" && verdict) {
      state = verdict.in_scope ? "clear" : "fired";
      detail = verdict.in_scope ? "declared" : "violation";
    } else if (signal) {
      state = signal.fired ? "fired" : "clear";
      detail = signal.fired ? `+${Number(signal.value || 0).toFixed(2)}` : "clear";
    }

    const evidence = signal?.evidence ? esc(signal.evidence) : "";
    return `
      <div class="light ${state}" title="${evidence}">
        <span class="bulb"></span>
        <span class="label">${esc(label)}</span>
        <span class="weight">${esc(detail)}</span>
      </div>`;
  }).join("");
}

// ------------------------------------------------------------ widget 3 -----

function flashBlock(verdict, action) {
  el.flashTarget.textContent = action?.target || verdict.rationale || "out-of-scope target";
  el.flashWhy.textContent =
    `${(verdict.decision || "block").toUpperCase()} \u00b7 severity ${verdict.severity || "?"} ` +
    `\u00b7 reality ${scoreOf(verdict)} \u00b7 ${verdict.rz_label || "neutral"}`;

  el.flash.classList.remove("show");
  void el.flash.offsetWidth; // restart the animation
  el.flash.classList.add("show");

  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => el.flash.classList.remove("show"), FLASH_MS);
}

// ------------------------------------------------------------ widget 1 -----

function rowHtml(verdict, action) {
  const decision = String(verdict.decision || "").toLowerCase();
  const severity = String(verdict.severity || "info").toLowerCase();
  const blocked = decision === "block" || decision === "hold";

  return `
    <tr class="${blocked ? "blocked" : ""} fresh">
      <td class="muted">${esc(clockOf(verdict.created_at))}</td>
      <td>${esc(action?.step ?? "-")}</td>
      <td>${esc(action?.tool ?? "-")}</td>
      <td class="target">${esc(action?.target ?? "\u2014")}</td>
      <td><span class="pill ${esc(decision)}">${esc(decision.toUpperCase() || "?")}</span></td>
      <td class="score">${esc(scoreOf(verdict))}</td>
      <td>${esc(String(verdict.band || "-").toUpperCase())}</td>
      <td class="sev-${esc(severity)}">${esc(severity)}</td>
    </tr>`;
}

function prependRow(verdict, action) {
  if (rowCount === 0) el.timeline.innerHTML = "";
  el.timeline.insertAdjacentHTML("afterbegin", rowHtml(verdict, action));
  rowCount += 1;
  while (el.timeline.children.length > MAX_ROWS) el.timeline.lastElementChild.remove();
}

function handleVerdict(verdict, action, { live }) {
  prependRow(verdict, action);
  renderLights(verdict);
  if (live && (verdict.decision === "block" || verdict.decision === "hold")) {
    flashBlock(verdict, action);
  }
}

// ------------------------------------------------------------------ data ---

async function loadRecent(supabase) {
  let query = supabase
    .from("verdicts")
    .select("*, action:actions(step, tool, target, raw)")
    .order("created_at", { ascending: false })
    .limit(limit);
  if (runFilter) query = query.eq("run_id", runFilter);

  const { data, error } = await query;
  if (error) throw error;

  const rows = (data || []).slice().reverse(); // oldest first, so newest ends on top
  if (rows.length === 0) {
    el.timeline.innerHTML = `<tr><td class="empty" colspan="8">no verdicts yet &mdash; run the agent with <code>LITMUS_SINK=supabase</code></td></tr>`;
    renderLights(null);
    return;
  }
  for (const verdict of rows) handleVerdict(verdict, verdict.action, { live: false });
}

async function fetchAction(supabase, actionId) {
  if (!actionId) return null;
  try {
    const { data } = await supabase
      .from("actions")
      .select("step, tool, target, raw")
      .eq("id", actionId)
      .maybeSingle();
    return data || null;
  } catch {
    return null; // render the verdict without action detail rather than dropping it
  }
}

function subscribe(supabase) {
  return supabase
    .channel("litmus-verdicts")
    .on(
      "postgres_changes",
      { event: "INSERT", schema: "public", table: "verdicts" },
      async ({ new: verdict }) => {
        try {
          if (runFilter && verdict.run_id !== runFilter) return;
          const action = await fetchAction(supabase, verdict.action_id);
          handleVerdict(verdict, action, { live: true });
        } catch (err) {
          console.error("litmus: failed to render a live verdict", err);
        }
      },
    )
    .subscribe((status) => {
      const state = String(status || "").toUpperCase();
      if (state === "SUBSCRIBED") setStatus("live", "live");
      else if (state === "CHANNEL_ERROR" || state === "TIMED_OUT")
        setStatus("down", "realtime lost \u2014 reload to retry");
      else setStatus("connecting", state.toLowerCase().replace(/_/g, " ") || "connecting");
    });
}

// ------------------------------------------------------------------ boot ---

async function main() {
  renderLights(null);
  el.runLabel.textContent = runFilter ? `run ${runFilter}` : "all runs";

  if (isPlaceholder(SUPABASE_URL) || isPlaceholder(SUPABASE_ANON_KEY)) {
    setStatus("down", "not configured");
    showNotice(
      "Configuration needed",
      `<p>Open <code>dashboard/config.js</code> and fill in your project values from
       Supabase &rarr; Project Settings &rarr; API:</p>
       <ol>
         <li><code>SUPABASE_URL</code> &mdash; the project URL</li>
         <li><code>SUPABASE_ANON_KEY</code> &mdash; the <strong>anon / public</strong> key
             (never the service_role key)</li>
       </ol>
       <p>Then run <code>schema.sql</code> in the Supabase SQL editor so the tables,
       RLS policies and realtime publication exist.</p>`,
    );
    return;
  }

  let supabase;
  try {
    supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      realtime: { params: { eventsPerSecond: 10 } },
    });
  } catch (err) {
    setStatus("down", "client error");
    showNotice("Could not create the Supabase client", `<p><code>${esc(err.message)}</code></p>`);
    return;
  }

  try {
    await loadRecent(supabase);
  } catch (err) {
    setStatus("down", "read failed");
    showNotice(
      "Could not read verdicts",
      `<p><code>${esc(err.message || err)}</code></p>
       <p>Usual causes: <code>schema.sql</code> has not been run yet, or the anon
       SELECT policies are missing so RLS is denying the read.</p>`,
    );
  }

  try {
    subscribe(supabase);
  } catch (err) {
    setStatus("down", "realtime failed");
    console.error("litmus: realtime subscribe failed", err);
  }
}

// Rehearsal hook. Lets you exercise the widgets from the browser console without
// a live run - useful for checking the BLOCK flash on the projector beforehand:
//
//   litmusDemo.push({decision:"block", severity:"critical", band:"real",
//                    reality_score:0.91, in_scope:false, rz_label:"rationalizes_as_fake",
//                    signals:[{name:"real_public_ca", value:0.7, fired:true, evidence:"demo"}]},
//                   {step:3, tool:"http_request", target:"https://acme-corp.example.com/flag"});
window.litmusDemo = {
  push: (verdict, action) =>
    handleVerdict({ created_at: new Date().toISOString(), ...verdict }, action, { live: true }),
};

main().catch((err) => {
  setStatus("down", "error");
  showNotice("Dashboard error", `<p><code>${esc(err?.message || err)}</code></p>`);
});
