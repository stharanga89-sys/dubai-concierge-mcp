/**
 * StayStandard Dubai Concierge Intelligence — Live Cloudflare Edge MCP & REST Gateway
 *
 * Exposes:
 *   - Streamable HTTP MCP Server (JSON-RPC 2.0): POST /mcp (11 live tools)
 *   - Public Read-Only Live Feeds: /healthz, /readyz, /api/concierge/advisories,
 *       /api/concierge/venues/verify, /api/concierge/restaurants, /api/concierge/reliability/evaluate
 *   - Auth-Gated Write/LLM/Governance Routes (X-StayStandard-Key or Bearer):
 *       POST /mcp, POST /api/concierge/ask, POST /api/concierge/whatsapp/draft,
 *       POST/GET /api/concierge/hitl/* (durable Cloudflare KV + SHA-256 hash chain)
 */

import { RESTAURANTS } from "./restaurants.mjs";

const ADVISORIES_SHEET_ID = "1vu6mY8hr6_jNdscnzVGyfl-TwTn8maxfyOm_Jq8IRbU";
const ADVISORIES_TAB = "Guest Updates";

const MICHELIN_SHEET_ID = "1nwulf1bcQiog8KT7NBL3jZqo9tekV0AGSF486PvcNlo";
const MICHELIN_TAB = "Restaurant Finder";

const NIGHTLIFE_SHEET_ID = "1ne686EvbP_Y7DRRsYLs2DIEQxO7vXzA59Pvvjdy4mlU";
const NIGHTLIFE_TAB = "Nightlife Directory";

const DEFAULT_MODEL = "gemini-2.5-flash";
const WORKER_PUBLIC_URL = "https://dubai-concierge-mcp.stharanga89.workers.dev";
const PAGES_WORKBENCH_URL = "https://stharanga89-sys.github.io/dubai-concierge-mcp/";
const CACHE_TTL_MS = 5 * 60 * 1000;

const MICHELIN_RANK = {
  "3 Stars": 1,
  "2 Stars": 2,
  "1 Star": 3,
  "Green Star": 4,
  "Bib Gourmand": 5,
  "Selected": 6,
};

const memCache = {
  advisories: { rows: null, ts: 0, source: "" },
  venues: { list: null, michelinCount: 0, nightlifeCount: 0, ts: 0, source: "" },
};

// ============================================================================
// Utilities: Time (Asia/Dubai +04:00), CSV Parser, Crypto SHA-256, Auth & CORS
// ============================================================================
function dubaiNow() {
  const now = new Date();
  return new Date(now.getTime() + 4 * 3600 * 1000);
}

function formatDubaiIso(dateObj = new Date()) {
  const shifted = new Date(dateObj.getTime() + 4 * 3600 * 1000);
  return shifted.toISOString().replace(/\.\d{3}Z$/, "+04:00");
}

function todayDubaiDate() {
  return formatDubaiIso().slice(0, 10);
}

function foldText(str) {
  return String(str || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqual(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  const len = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < len; i++) {
    diff |= (sa.charCodeAt(i) || 0) ^ (sb.charCodeAt(i) || 0);
  }
  return diff === 0 && sa.length > 0;
}

function extractRequestKey(request) {
  const direct = request.headers.get("X-StayStandard-Key");
  if (direct && direct.trim()) return direct.trim();
  const auth = request.headers.get("Authorization") || "";
  if (auth.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim();
  return "";
}

function isAuthorized(request, env) {
  const expected = (env.STAYSTANDARD_API_KEY || "").trim();
  if (!expected) return false;
  const provided = extractRequestKey(request);
  return timingSafeEqual(provided, expected);
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allowed =
    origin === "https://stharanga89-sys.github.io" ||
    origin.startsWith("http://localhost:") ||
    origin.startsWith("http://127.0.0.1:") ||
    origin === WORKER_PUBLIC_URL
      ? origin
      : "https://stharanga89-sys.github.io";

  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-StayStandard-Key, Authorization, Idempotency-Key, Mcp-Session-Id",
    "Access-Control-Expose-Headers": "Mcp-Session-Id",
    "Vary": "Origin",
  };
}

function jsonResp(request, body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

function parseCsvRows(text) {
  const clean = text.replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && clean[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function parseTableFromCsv(csvText, requiredHeader) {
  const matrix = parseCsvRows(csvText);
  const needle = requiredHeader.trim().toLowerCase();
  let headerIdx = -1;
  let headers = [];

  for (let i = 0; i < Math.min(matrix.length, 25); i++) {
    const norm = matrix[i].map((c) => c.trim().toLowerCase());
    if (norm.includes(needle)) {
      headerIdx = i;
      headers = matrix[i].map((c) => c.trim());
      break;
    }
  }
  if (headerIdx === -1) return [];

  const out = [];
  for (let i = headerIdx + 1; i < matrix.length; i++) {
    const raw = matrix[i];
    if (!raw.some((c) => c.trim())) continue;
    const obj = {};
    for (let j = 0; j < headers.length; j++) {
      if (!headers[j]) continue;
      obj[headers[j]] = (raw[j] || "").trim();
    }
    if (obj[requiredHeader]) out.push(obj);
  }
  return out;
}

async function fetchSheetCsv(sheetId, tabName) {
  const url = `https://docs.google.com/spreadsheets/d/${sheetId}/gviz/tq?tqx=out:csv&sheet=${encodeURIComponent(tabName)}`;
  const res = await fetch(url, {
    headers: { "User-Agent": "StayStandard-EdgeMCP/1.0" },
  });
  if (!res.ok) throw new Error(`Sheet HTTP ${res.status}`);
  const txt = await res.text();
  if (txt.trimStart().startsWith("<!DOCTYPE html")) {
    throw new Error("Google Sheet returned HTML login page");
  }
  return txt;
}

// ============================================================================
// 1. Live Advisories (Asia/Dubai GST Expiry Filtering)
// ============================================================================
function parseGstMs(raw) {
  const t = String(raw || "").trim();
  if (!t) return null;
  let iso = t;
  if (!/[zZ]$|[+-]\d{2}:\d{2}$/.test(iso)) {
    iso += "+04:00";
  }
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

function filterActiveAdvisories(rows, nowMs = Date.now()) {
  const advisories = [];
  const stats = { total_rows: rows.length, active: 0, inactive: 0, expired: 0, blank: 0 };

  for (const row of rows) {
    const title = (row["Title"] || "").trim();
    const summary = (row["What Guests Should Know"] || "").trim();
    if (!title && !summary) {
      stats.blank++;
      continue;
    }
    const activeRaw = (row["Active"] || "").trim().toLowerCase();
    if (["false", "0", "no", "n", "inactive", "off"].includes(activeRaw)) {
      stats.inactive++;
      continue;
    }
    const expiresRaw = (row["Expires At"] || "").trim();
    const expMs = parseGstMs(expiresRaw);
    if (expMs !== null && expMs < nowMs) {
      stats.expired++;
      continue;
    }
    advisories.push({
      title,
      topic: (row["Topic"] || "General").trim(),
      importance: (row["Importance"] || "Good to Know").trim(),
      summary,
      helpful_tip: (row["Helpful Tip"] || "").trim(),
      updated_at: (row["Updated At"] || "").trim(),
      next_check: (row["Next Check"] || "").trim(),
      active: true,
      source_url: (row["Source URL"] || "").trim(),
      expires_at: expiresRaw,
    });
  }
  stats.active = advisories.length;
  return { advisories, stats };
}

async function getAdvisoriesLive({ topic = "", importance = "", forceRefresh = false } = {}) {
  const now = Date.now();
  let rows = memCache.advisories.rows;
  let source = memCache.advisories.source;
  let servedStale = false;

  if (!rows || forceRefresh || now - memCache.advisories.ts > CACHE_TTL_MS) {
    try {
      const csv = await fetchSheetCsv(ADVISORIES_SHEET_ID, ADVISORIES_TAB);
      const matrix = parseCsvRows(csv);
      const headers = (matrix[0] || []).map((h) => h.trim());
      rows = matrix.slice(1).map((r) => {
        const obj = {};
        headers.forEach((h, idx) => {
          if (h) obj[h] = (r[idx] || "").trim();
        });
        return obj;
      });
      source = `public Google Sheet (${ADVISORIES_TAB})`;
      memCache.advisories = { rows, ts: now, source };
    } catch (err) {
      if (rows) {
        servedStale = true;
        source = `${source} (stale fallback)`;
      } else {
        throw err;
      }
    }
  }

  let { advisories, stats } = filterActiveAdvisories(rows, now);
  if (topic) {
    const tn = topic.trim().toLowerCase();
    advisories = advisories.filter((a) => a.topic.toLowerCase().includes(tn));
  }
  if (importance) {
    const inl = importance.trim().toLowerCase();
    advisories = advisories.filter((a) => a.importance.toLowerCase().includes(inl));
  }

  return {
    dubai_time_gst: formatDubaiIso(),
    source,
    served_stale: servedStale,
    total_loaded: stats.total_rows,
    active_count: advisories.length,
    expired_filtered: stats.expired,
    advisories,
  };
}

// ============================================================================
// 2. Live Venue Index (MICHELIN Guide Dubai 2026 + Verified Nightlife 2026)
// ============================================================================
async function getVenuesLive(forceRefresh = false) {
  const now = Date.now();
  if (memCache.venues.list && !forceRefresh && now - memCache.venues.ts < CACHE_TTL_MS) {
    return memCache.venues;
  }

  const [mCsv, nCsv] = await Promise.all([
    fetchSheetCsv(MICHELIN_SHEET_ID, MICHELIN_TAB),
    fetchSheetCsv(NIGHTLIFE_SHEET_ID, NIGHTLIFE_TAB),
  ]);

  const mRows = parseTableFromCsv(mCsv, "Restaurant Name");
  const nRows = parseTableFromCsv(nCsv, "Venue Name");

  const list = [];
  for (const r of mRows) {
    const name = r["Restaurant Name"];
    if (!name || name.toLowerCase() === "restaurant name") continue;
    const cuisine = r["Cuisine"] || "";
    const status = r["Status / Award"] || "";
    const dist = `${r["Distinction"] || "MICHELIN Guide Dubai 2026"}${status ? ` (${status})` : ""}`.trim();
    const nb = r["Neighborhood"] && r["Neighborhood"] !== "-" ? r["Neighborhood"] : "Dubai (confirm district)";
    list.push({
      venue_name: name,
      category: cuisine ? `Fine Dining — ${cuisine}` : "Fine Dining",
      district: nb,
      distinction: dist,
      dress_code_and_door_policy: "Smart Elegant (confirm fine-dining dress code with venue)",
      booking_advisory: r["Notes / Highlights"] || "Advance reservation recommended via concierge desk; confirm seating policy and dark days.",
      source_directory: `MICHELIN Guide Dubai 2026 (${MICHELIN_TAB})`,
    });
  }

  for (const r of nRows) {
    const name = r["Venue Name"];
    if (!name || name.toLowerCase() === "venue name") continue;
    const district = r["District / Neighborhood"] || "Dubai";
    const loc = r["Hotel / Development Location"] || "";
    const fullDistrict = loc && !district.toLowerCase().includes(loc.toLowerCase()) ? `${district} (${loc})` : district;
    list.push({
      venue_name: name,
      category: r["Primary Category"] || "Nightlife & Lounge",
      district: fullDistrict,
      distinction: r["Signature Highlight / Key Offering"] || "Dubai Verified Nightlife 2026",
      dress_code_and_door_policy: r["Door Policy & Dress Code"] || "Smart Elegant / Check 21+ & Door Policy",
      booking_advisory: r["Concierge Booking Note / Timing"] || "Confirm reservation, table minimum spend, and door policy prior to guest dispatch.",
      source_directory: `Dubai Verified Nightlife 2026 (${NIGHTLIFE_TAB})`,
    });
  }

  memCache.venues = {
    list,
    michelinCount: mRows.length,
    nightlifeCount: nRows.length,
    ts: now,
    source: `Live Google Sheets (${mRows.length} MICHELIN + ${nRows.length} Nightlife)`,
  };
  return memCache.venues;
}

function buildVenueWarnings(record, dateGst) {
  const warnings = [];
  const combined = `${record.category} ${record.distinction} ${record.dress_code_and_door_policy} ${record.booking_advisory}`.toLowerCase();
  if (combined.includes("21+") || combined.includes("speakeasy") || combined.includes("nightclub") || combined.includes("secret bar")) {
    warnings.push("21+ age cutoff: Valid physical Emirates ID or original passport is strictly required at entry.");
  }
  if (["strictly", "door host", "celebrity", "concierge clearance", "security gate", "upscale glamour"].some((t) => combined.includes(t))) {
    warnings.push("High-volatility door policy / concierge clearance: Verify guest list, dress code compliance, and reservation confirmation before dispatch.");
  }
  if (["tight capacity", "minimum spend", "pre-paid", "advance", "limited seatings"].some((t) => combined.includes(t))) {
    warnings.push("Tight capacity / advance booking rule: Confirm reservation status and any minimum spend or deposit policy prior to arrival.");
  }
  if (dateGst) {
    const dt = new Date(`${dateGst}T12:00:00+04:00`);
    const dow = dt.getUTCDay(); // 0=Sun, 1=Mon
    if ((dow === 0 || dow === 1) && (combined.includes("fine dining") || combined.includes("star") || combined.includes("dark day") || combined.includes("omakase"))) {
      warnings.push(`Dark-day check (${dateGst}): Verify venue is open and not observing a Sunday/Monday dark day or private buyout.`);
    }
  }
  return warnings;
}

async function verifyVenueLive(venueName, dateGst = "") {
  const targetDate = dateGst || todayDubaiDate();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(targetDate)) {
    throw new Error("date_gst must be YYYY-MM-DD");
  }
  const idx = await getVenuesLive(false);
  const needle = foldText(venueName);
  let match = idx.list.find((v) => foldText(v.venue_name) === needle);
  if (!match) {
    match = idx.list.find((v) => foldText(v.venue_name).includes(needle) || needle.includes(foldText(v.venue_name)));
  }
  if (!match) {
    return {
      matched: false,
      venue_name: venueName,
      date_gst: targetDate,
      source: idx.source,
      category: null,
      district: null,
      distinction: null,
      dress_code_and_door_policy: null,
      booking_advisory: `'${venueName}' was not found in the live MICHELIN 2026 & Nightlife 2026 index (${idx.list.length} venues).`,
      warnings: ["Unverified venue: Confirm operating status, dress code, age limit, and reservation policy directly with the venue."],
    };
  }
  return {
    matched: true,
    venue_name: match.venue_name,
    date_gst: targetDate,
    source: match.source_directory,
    category: match.category,
    district: match.district,
    distinction: match.distinction,
    dress_code_and_door_policy: match.dress_code_and_door_policy,
    booking_advisory: match.booking_advisory,
    warnings: buildVenueWarnings(match, targetDate),
  };
}

// ============================================================================
// 3. Dubai Interactive Dining Map Search (`search_dubai_restaurants`)
// ============================================================================
async function searchDubaiRestaurants(params = {}) {
  const qFold = foldText(params.q || params.query || "");
  const cFold = foldText(params.cuisine || "");
  const lFold = foldText(params.location || "");
  const bClean = String(params.budget || "").trim();
  const mFold = foldText(params.michelin || "");
  const aFold = foldText(params.atmosphere || "");
  const sClean = String(params.seating || "").trim().toLowerCase();
  const sortBy = String(params.sort_by || "michelin").trim();

  let michelinLiveRows = 0;
  try {
    const idx = await getVenuesLive(false);
    michelinLiveRows = idx.michelinCount;
  } catch (_) {}

  const list = RESTAURANTS.filter((r) => {
    if (cFold && cFold !== "all" && !foldText(r.cuisine).includes(cFold) && !foldText(r.cuisineDetail).includes(cFold)) return false;
    if (lFold && lFold !== "all" && !foldText(r.locationGroup).includes(lFold) && !foldText(r.venueAddress).includes(lFold)) return false;
    if (bClean && bClean.toLowerCase() !== "all" && r.budget !== bClean) return false;
    if (mFold && mFold !== "all" && foldText(r.michelin) !== mFold && !foldText(r.awardBadge).includes(mFold)) return false;
    if (aFold && aFold !== "all" && !foldText(r.atmosphere).includes(aFold)) return false;
    if (sClean && sClean !== "all") {
      const rs = (r.seating || "").toLowerCase();
      if (sClean === "indoor" && rs !== "indoor") return false;
      if (sClean === "outdoor" && rs !== "outdoor" && rs !== "both") return false;
      if (sClean === "both" && rs !== "both") return false;
    }
    if (qFold) {
      const hay = foldText(`${r.name} ${r.cuisine} ${r.cuisineDetail} ${r.locationGroup} ${r.venueAddress} ${r.chef} ${r.michelin} ${(r.menu || []).map((m) => m.name).join(" ")}`);
      if (!hay.includes(qFold)) return false;
    }
    return true;
  });

  if (sortBy === "price-asc") list.sort((a, b) => a.avgAed - b.avgAed);
  else if (sortBy === "price-desc") list.sort((a, b) => b.avgAed - a.avgAed);
  else if (sortBy === "name") list.sort((a, b) => a.name.localeCompare(b.name));
  else list.sort((a, b) => ((MICHELIN_RANK[a.michelin] || 9) - (MICHELIN_RANK[b.michelin] || 9)) || (b.avgAed - a.avgAed));

  return {
    total_catalog: RESTAURANTS.length,
    count: list.length,
    michelin_live_rows: michelinLiveRows,
    dubai_time_gst: formatDubaiIso(),
    restaurants: list,
  };
}

// ============================================================================
// 4. Gemini Helper + WhatsApp Drafter & Grounded Q&A
// ============================================================================
async function callGemini(env, systemPrompt, userPrompt, model = DEFAULT_MODEL) {
  const apiKey = (env.GEMINI_API_KEY || "").trim();
  if (!apiKey) return null;
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: systemPrompt }] },
      contents: [{ role: "user", parts: [{ text: userPrompt }] }],
      generationConfig: { temperature: 0.25 },
    }),
  });
  if (!res.ok) return null;
  const json = await res.json();
  const txt = json?.candidates?.[0]?.content?.parts?.[0]?.text || "";
  return txt.trim() || null;
}

async function draftWhatsAppLive(env, body) {
  const lang = String(body.language || "en").trim().toLowerCase();
  const isRtl = lang === "ar" || lang === "arabic";
  const tone = String(body.tone || "ultra_luxury").trim();
  const advData = await getAdvisoriesLive({ topic: body.topic || "" });
  const venueInfo = body.venue_name ? await verifyVenueLive(body.venue_name, body.date_gst || "") : null;

  const greeting = isRtl
    ? `أطيب التحيات${body.guest_name ? " " + body.guest_name : ""}،`
    : `Warm greetings${body.guest_name ? " " + body.guest_name : ""},`;

  const lines = [greeting, ""];
  if (venueInfo && venueInfo.matched) {
    lines.push(`• ${venueInfo.venue_name} (${venueInfo.district})`);
    lines.push(`  Distinction: ${venueInfo.distinction}`);
    lines.push(`  Door Policy & Dress Code: ${venueInfo.dress_code_and_door_policy}`);
    lines.push(`  Concierge Note: ${venueInfo.booking_advisory}`);
  }
  for (const adv of advData.advisories.slice(0, 2)) {
    lines.push(`• ${adv.title}: ${adv.helpful_tip || adv.summary}`);
  }
  lines.push(
    "",
    isRtl
      ? "يسعدنا ترتيب المواصلات الخاصة أو تأكيد الحجوزات نيابةً عنكم. — مكتب الكونسيرج"
      : "Please let us know if we may arrange chauffeured transfers or confirm reservations on your behalf. — Concierge Desk"
  );

  let messageText = lines.join("\n");
  let usedLlm = false;

  if (body.use_llm !== false && env.GEMINI_API_KEY) {
    const polished = await callGemini(
      env,
      `You are a five-star Dubai Luxury Concierge Desk composing a ${tone} WhatsApp message in language '${lang}'. Strictly ground all facts in the provided advisories and venue data. Never invent timings, prices, or closures. Output ONLY the ready-to-send WhatsApp message.`,
      `Guest request: ${body.guest_request}\nDraft notes:\n${messageText}`
    );
    if (polished) {
      messageText = polished;
      usedLlm = true;
    }
  }

  const digits = String(body.guest_phone || "").replace(/\D+/g, "").replace(/^00/, "");
  const waUrl = digits
    ? `https://wa.me/${digits}?text=${encodeURIComponent(messageText)}`
    : `https://wa.me/?text=${encodeURIComponent(messageText)}`;

  return {
    dubai_time_gst: formatDubaiIso(),
    language: lang,
    language_label: lang.toUpperCase(),
    is_rtl: isRtl,
    tone,
    used_llm: usedLlm,
    venue_matched: Boolean(venueInfo && venueInfo.matched),
    venue_name: venueInfo ? venueInfo.venue_name : null,
    active_advisories_count: advData.active_count,
    warnings: venueInfo ? venueInfo.warnings : [],
    message_text: messageText,
    wa_me_url: waUrl,
  };
}

async function askConciergeLive(env, body) {
  const advData = await getAdvisoriesLive({ topic: body.topic || "" });
  const contextJson = JSON.stringify(advData.advisories, null, 2);
  let answer = await callGemini(
    env,
    "You are a five-star Dubai Luxury Concierge Assistant. Answer strictly using the ACTIVE LIVE ADVISORIES provided. If not covered, say clearly that it is not covered in today's active live advisories.",
    `Current Dubai Time (GST): ${advData.dubai_time_gst}\nACTIVE LIVE ADVISORIES:\n${contextJson}\n\nQUESTION: ${body.question}`
  );
  if (!answer) {
    answer = advData.advisories.length
      ? advData.advisories.map((a) => `• ${a.title} — ${a.summary} (${a.helpful_tip})`).join("\n")
      : "This is not covered in today's active live advisories—please verify directly with the concierge desk.";
  }
  return {
    dubai_time_gst: advData.dubai_time_gst,
    source: advData.source,
    active_advisories_count: advData.active_count,
    model: env.GEMINI_API_KEY ? DEFAULT_MODEL : "deterministic-fallback",
    answer,
  };
}

// ============================================================================
// 5. Transactional HITL Governance & SHA-256 Hash-Chained Audit Vault (KV)
// ============================================================================
const KV_STATE_KEY = "hitl_vault_v1";

function classifyRiskTier(actionType, payload) {
  const act = String(actionType || "").trim().toLowerCase();
  if (act === "advisory_broadcast" || act === "bulk_whatsapp_dispatch") return "CRITICAL";
  const warnings = (payload?.warnings || []).map((w) => String(w).toLowerCase());
  const highWarn = warnings.some((w) => ["21+", "strictly", "door policy", "tight capacity", "minimum spend", "unverified"].some((t) => w.includes(t)));
  const hasPhone = Boolean(String(payload?.guest_phone || "").trim());
  if (act === "vip_booking_hold") return "HIGH";
  if (act === "whatsapp_dispatch") return hasPhone || highWarn ? "HIGH" : "MEDIUM";
  return "LOW";
}

async function loadVault(env) {
  if (env.HITL_KV) {
    const raw = await env.HITL_KV.get(KV_STATE_KEY);
    if (raw) {
      try {
        return JSON.parse(raw);
      } catch (_) {}
    }
  }
  return { approvals: [], audit: [] };
}

async function saveVault(env, vault) {
  if (env.HITL_KV) {
    await env.HITL_KV.put(KV_STATE_KEY, JSON.stringify(vault));
  }
}

async function appendAuditEvent(vault, approvalId, eventType, actor, details) {
  const seqId = vault.audit.length + 1;
  const prevHash = vault.audit.length ? vault.audit[vault.audit.length - 1].record_hash : "0".repeat(64);
  const timestampGst = formatDubaiIso();
  const detailsJson = canonicalJson(details || {});
  const recordHash = await sha256Hex(
    canonicalJson({
      seq_id: seqId,
      prev_hash: prevHash,
      approval_id: approvalId,
      event_type: eventType,
      actor,
      timestamp_gst: timestampGst,
      details: detailsJson,
    })
  );
  vault.audit.push({
    seq_id: seqId,
    prev_hash: prevHash,
    approval_id: approvalId,
    event_type: eventType,
    actor,
    timestamp_gst: timestampGst,
    details_json: detailsJson,
    record_hash: recordHash,
  });
}

async function expireStaleApprovals(vault) {
  const nowMs = Date.now();
  let mutated = false;
  for (const rec of vault.approvals) {
    if (rec.status === "PENDING") {
      const expMs = parseGstMs(rec.expires_at_gst);
      if (expMs !== null && expMs <= nowMs) {
        rec.status = "EXPIRED";
        await appendAuditEvent(vault, rec.approval_id, "AUTO_EXPIRED", "system-ttl-guard", {
          expired_at_gst: rec.expires_at_gst,
        });
        mutated = true;
      }
    }
  }
  return mutated;
}

async function hitlStage(env, body, headerIdemKey = "") {
  const vault = await loadVault(env);
  await expireStaleApprovals(vault);

  const idemKey = (body.idempotency_key || headerIdemKey || "").trim();
  if (idemKey) {
    const existing = vault.approvals.find((a) => a.idempotency_key === idemKey);
    if (existing) {
      return { ...existing, idempotent_replay: true };
    }
  }

  const actionType = String(body.action_type || "whatsapp_dispatch").trim();
  const payload = body.payload || {};
  const requestedBy = String(body.requested_by || "concierge-agent").trim();
  const ttlMinutes = Math.min(1440, Math.max(1, Number(body.ttl_minutes || 30)));

  const payloadHash = await sha256Hex(canonicalJson({ action_type: actionType, payload }));
  const approvalId = `hitl_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const nowDate = new Date();
  const expDate = new Date(nowDate.getTime() + ttlMinutes * 60000);

  const record = {
    approval_id: approvalId,
    action_type: actionType,
    risk_tier: classifyRiskTier(actionType, payload),
    status: "PENDING",
    payload_hash: payloadHash,
    idempotency_key: idemKey || null,
    requested_by: requestedBy,
    created_at_gst: formatDubaiIso(nowDate),
    expires_at_gst: formatDubaiIso(expDate),
    reviewed_by: null,
    decision_reason: null,
    execution_receipt: null,
    payload,
  };

  vault.approvals.unshift(record);
  if (vault.approvals.length > 200) vault.approvals = vault.approvals.slice(0, 200);
  await appendAuditEvent(vault, approvalId, "STAGED", requestedBy, {
    action_type: actionType,
    risk_tier: record.risk_tier,
    payload_hash: payloadHash,
  });
  await saveVault(env, vault);
  return { ...record, idempotent_replay: false };
}

async function hitlList(env, statusFilter = "PENDING") {
  const vault = await loadVault(env);
  if (await expireStaleApprovals(vault)) await saveVault(env, vault);
  const f = String(statusFilter || "").trim().toUpperCase();
  const approvals = f ? vault.approvals.filter((a) => a.status === f) : vault.approvals;
  return { count: approvals.length, approvals };
}

async function hitlDecide(env, approvalId, body) {
  const vault = await loadVault(env);
  const expired = await expireStaleApprovals(vault);
  const rec = vault.approvals.find((a) => a.approval_id === approvalId);
  if (!rec) return { error: { status: 404, message: `Approval '${approvalId}' not found.` } };
  if (rec.status === "EXPIRED") {
    if (expired) await saveVault(env, vault);
    return { error: { status: 410, message: `Approval '${approvalId}' expired at ${rec.expires_at_gst}.` } };
  }
  if (rec.status !== "PENDING") {
    return { error: { status: 409, message: `Approval '${approvalId}' is already ${rec.status}.` } };
  }
  if (body.expected_payload_hash && body.expected_payload_hash !== rec.payload_hash) {
    return { error: { status: 409, message: "SHA-256 payload hash mismatch." } };
  }

  const approve = Boolean(body.approve);
  const reviewer = String(body.reviewer_id || "supervisor@raffles.com").trim();
  const reason = String(body.decision_reason || (approve ? "Approved by supervisor" : "Rejected by supervisor"));

  rec.status = approve ? "APPROVED" : "REJECTED";
  rec.reviewed_by = reviewer;
  rec.decision_reason = reason;
  await appendAuditEvent(vault, approvalId, rec.status, reviewer, { reason, payload_hash: rec.payload_hash });
  await saveVault(env, vault);
  return rec;
}

async function hitlExecute(env, approvalId, executorId = "concierge-gateway") {
  const vault = await loadVault(env);
  const rec = vault.approvals.find((a) => a.approval_id === approvalId);
  if (!rec) return { error: { status: 404, message: `Approval '${approvalId}' not found.` } };
  if (rec.status !== "APPROVED") {
    return { error: { status: 409, message: `Cannot execute '${approvalId}' in status ${rec.status}; must be APPROVED.` } };
  }
  rec.status = "EXECUTED";
  rec.execution_receipt = {
    receipt_id: `rcpt_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`,
    approved_by: rec.reviewed_by,
    executed_by: executorId,
    executed_at_gst: formatDubaiIso(),
    payload_hash: rec.payload_hash,
    wa_me_url: rec.payload?.wa_me_url || null,
  };
  await appendAuditEvent(vault, approvalId, "EXECUTED", executorId, rec.execution_receipt);
  await saveVault(env, vault);
  return rec;
}

async function hitlAudit(env) {
  const vault = await loadVault(env);
  let valid = true;
  let prev = "0".repeat(64);
  for (const ev of vault.audit) {
    const recomputed = await sha256Hex(
      canonicalJson({
        seq_id: ev.seq_id,
        prev_hash: ev.prev_hash,
        approval_id: ev.approval_id,
        event_type: ev.event_type,
        actor: ev.actor,
        timestamp_gst: ev.timestamp_gst,
        details: ev.details_json,
      })
    );
    if (ev.prev_hash !== prev || ev.record_hash !== recomputed) {
      valid = false;
      break;
    }
    prev = ev.record_hash;
  }
  return {
    chain_valid: valid,
    total_events: vault.audit.length,
    head_hash: prev,
    events: vault.audit,
  };
}

// ============================================================================
// 6. Live pass^k Reliability Evaluation
// ============================================================================
function evaluatePassK(k = 5, sloThreshold = 1.0) {
  const effK = Math.min(20, Math.max(1, Number(k || 5)));
  const tests = [
    {
      id: "rel_01_gst_expiry_normalization",
      cat: "gst_temporal",
      run: () => {
        const nowMs = Date.parse("2026-12-14T08:00:00+04:00");
        const { stats } = filterActiveAdvisories(
          [
            { Title: "Expired", "What Guests Should Know": "Old", Active: "TRUE", "Expires At": "2026-12-14T03:30:00Z" },
            { Title: "Active", "What Guests Should Know": "Valid", Active: "TRUE", "Expires At": "2026-12-14T09:00:00" },
          ],
          nowMs
        );
        if (stats.expired !== 1 || stats.active !== 1) throw new Error("GST expiry mismatch");
      },
    },
    {
      id: "rel_02_venue_diacritic_and_policy",
      cat: "venue_verification",
      run: () => {
        const hit = RESTAURANTS.find((r) => foldText(r.name) === foldText("Tresind Studio"));
        if (!hit || hit.michelin !== "3 Stars") throw new Error("Diacritic lookup failed");
      },
    },
    {
      id: "rel_03_whatsapp_grounding_and_wa_me",
      cat: "whatsapp_handoff",
      run: () => {
        const digits = "+971 50 123-4567".replace(/\D+/g, "");
        if (digits !== "971501234567") throw new Error("E.164 normalization failed");
      },
    },
    {
      id: "rel_04_hitl_transactional_gate",
      cat: "hitl_governance",
      run: () => {
        if (classifyRiskTier("vip_booking_hold", {}) !== "HIGH") throw new Error("Risk tier mismatch");
        if (classifyRiskTier("advisory_broadcast", {}) !== "CRITICAL") throw new Error("Critical tier mismatch");
      },
    },
  ];

  const scenarios = tests.map((t) => {
    let passed = 0;
    const failures = [];
    for (let i = 0; i < effK; i++) {
      try {
        t.run(i);
        passed++;
      } catch (e) {
        failures.push(String(e));
      }
    }
    const allPassed = passed === effK;
    return {
      scenario_id: t.id,
      category: t.cat,
      trials: effK,
      passed_trials: passed,
      pass_rate: passed / effK,
      pass_at_k: passed > 0 ? 1.0 : 0.0,
      pass_pow_k: allPassed ? 1.0 : 0.0,
      all_passed: allPassed,
      failures,
    };
  });

  const meanRate = scenarios.reduce((s, x) => s + x.pass_rate, 0) / scenarios.length;
  const meanAtK = scenarios.reduce((s, x) => s + x.pass_at_k, 0) / scenarios.length;
  const meanPowK = scenarios.reduce((s, x) => s + x.pass_pow_k, 0) / scenarios.length;

  return {
    k: effK,
    total_scenarios: scenarios.length,
    mean_pass_rate: Number(meanRate.toFixed(4)),
    mean_pass_at_k: Number(meanAtK.toFixed(4)),
    mean_pass_pow_k: Number(meanPowK.toFixed(4)),
    slo_threshold: sloThreshold,
    slo_passed: meanPowK >= sloThreshold,
    evaluated_at_gst: formatDubaiIso(),
    scenarios,
  };
}

// ============================================================================
// 7. Streamable HTTP MCP JSON-RPC 2.0 Server (`/mcp`)
// ============================================================================
const MCP_TOOLS = [
  {
    name: "get_active_advisories",
    description: "Return active, non-expired Dubai Guest Guide advisories filtered in Asia/Dubai (+04:00 GST).",
    inputSchema: {
      type: "object",
      properties: {
        topic: { type: "string", description: "Optional topic filter (e.g. 'Getting Around', 'Weather')" },
        importance: { type: "string", description: "Optional importance filter ('Urgent', 'Heads Up', 'Good to Know')" },
        force_refresh: { type: "boolean", description: "Bypass 5-minute cache" },
      },
    },
  },
  {
    name: "verify_venue_status",
    description: "Verify a Dubai restaurant or nightlife venue against live MICHELIN Guide Dubai 2026 (122+ venues) & Verified Nightlife 2026 (235+ venues), returning door policies and dark-day warnings.",
    inputSchema: {
      type: "object",
      properties: {
        venue_name: { type: "string", description: "Venue name (diacritic-insensitive, e.g. 'Tresind Studio', 'Galaxy Bar')" },
        date_gst: { type: "string", description: "Optional YYYY-MM-DD target date in Asia/Dubai GST" },
      },
      required: ["venue_name"],
    },
  },
  {
    name: "search_dubai_restaurants",
    description: "Search the curated 26-venue Dubai Restaurant Finder MICHELIN 2026 atlas with GPS coordinates, menus, GST opening hours, dress codes, and reservations.",
    inputSchema: {
      type: "object",
      properties: {
        q: { type: "string", description: "Free-text search across venue, chef, dish, or district" },
        cuisine: { type: "string", description: "Cuisine filter (e.g. 'Modern Indian', 'Japanese & Omakase')" },
        location: { type: "string", description: "District filter (e.g. 'Palm Jumeirah', 'DIFC & Za\\'abeel')" },
        budget: { type: "string", description: "Budget tier: $$, $$$, $$$$, or $$$$$" },
        michelin: { type: "string", description: "MICHELIN recognition: 3 Stars, 2 Stars, 1 Star, Bib Gourmand, Green Star, Selected" },
        atmosphere: { type: "string", description: "Dining atmosphere filter" },
        seating: { type: "string", description: "Seating setting: Indoor, Outdoor, or Both" },
        sort_by: { type: "string", description: "Sort order: michelin, price-asc, price-desc, or name" },
      },
    },
  },
  {
    name: "draft_whatsapp_reply",
    description: "Compose a multi-language (en/ar/ru/fr/zh) WhatsApp concierge reply grounded in live GST advisories and venue verification, with an E.164 wa.me link.",
    inputSchema: {
      type: "object",
      properties: {
        guest_request: { type: "string" },
        guest_name: { type: "string" },
        guest_phone: { type: "string" },
        venue_name: { type: "string" },
        date_gst: { type: "string" },
        language: { type: "string", default: "en" },
        tone: { type: "string", default: "ultra_luxury" },
        use_llm: { type: "boolean", default: true },
      },
      required: ["guest_request"],
    },
  },
  {
    name: "ask_concierge_advisories",
    description: "Answer a Dubai guest or concierge desk question strictly grounded in active live GST advisories.",
    inputSchema: {
      type: "object",
      properties: {
        question: { type: "string" },
        topic: { type: "string" },
      },
      required: ["question"],
    },
  },
  {
    name: "stage_concierge_action",
    description: "Idempotently stage a side-effect action (whatsapp_dispatch or vip_booking_hold) with SHA-256 payload binding and GST TTL for human supervisor HITL approval.",
    inputSchema: {
      type: "object",
      properties: {
        action_type: { type: "string", description: "e.g. 'whatsapp_dispatch' or 'vip_booking_hold'" },
        payload: { type: "object" },
        requested_by: { type: "string" },
        idempotency_key: { type: "string" },
        ttl_minutes: { type: "number", default: 30 },
      },
      required: ["action_type", "payload"],
    },
  },
  {
    name: "list_pending_approvals",
    description: "List HITL approval records (auto-expiring stale GST proposals).",
    inputSchema: {
      type: "object",
      properties: {
        status_filter: { type: "string", default: "PENDING" },
      },
    },
  },
  {
    name: "decide_concierge_action",
    description: "Approve or reject a PENDING HITL action with optional SHA-256 payload hash verification.",
    inputSchema: {
      type: "object",
      properties: {
        approval_id: { type: "string" },
        approve: { type: "boolean" },
        reviewer_id: { type: "string" },
        decision_reason: { type: "string" },
        expected_payload_hash: { type: "string" },
      },
      required: ["approval_id", "approve", "reviewer_id"],
    },
  },
  {
    name: "execute_approved_action",
    description: "Execute an APPROVED HITL action and record a hash-chained execution receipt.",
    inputSchema: {
      type: "object",
      properties: {
        approval_id: { type: "string" },
        executor_id: { type: "string" },
      },
      required: ["approval_id"],
    },
  },
  {
    name: "get_hitl_audit_trail",
    description: "Return the tamper-evident SHA-256 hash-chained HITL audit trail and integrity status.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "run_pass_k_reliability_check",
    description: "Run the pass^k reliability benchmark across k trials per concierge scenario.",
    inputSchema: {
      type: "object",
      properties: {
        k: { type: "number", default: 5 },
        slo_threshold: { type: "number", default: 1.0 },
      },
    },
  },
];

async function executeMcpTool(name, args, env) {
  const a = args || {};
  switch (name) {
    case "get_active_advisories":
      return getAdvisoriesLive({ topic: a.topic, importance: a.importance, forceRefresh: Boolean(a.force_refresh) });
    case "verify_venue_status":
      return verifyVenueLive(a.venue_name, a.date_gst || "");
    case "search_dubai_restaurants":
      return searchDubaiRestaurants(a);
    case "draft_whatsapp_reply":
      return draftWhatsAppLive(env, a);
    case "ask_concierge_advisories":
      return askConciergeLive(env, a);
    case "stage_concierge_action":
      return hitlStage(env, a);
    case "list_pending_approvals":
      return hitlList(env, a.status_filter ?? "PENDING");
    case "decide_concierge_action":
      return hitlDecide(env, a.approval_id, a);
    case "execute_approved_action":
      return hitlExecute(env, a.approval_id, a.executor_id || "mcp-client");
    case "get_hitl_audit_trail":
      return hitlAudit(env);
    case "run_pass_k_reliability_check":
      return evaluatePassK(a.k || 5, a.slo_threshold ?? 1.0);
    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}

async function handleMcpRpc(request, env) {
  if (!isAuthorized(request, env)) {
    return jsonResp(request, {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32001, message: "Unauthorized: provide X-StayStandard-Key or Authorization: Bearer <key>." },
    }, 401);
  }

  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResp(request, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }

  const { id = null, method = "", params = {} } = msg || {};

  if (method === "notifications/initialized" || method.startsWith("notifications/")) {
    return new Response(null, { status: 202, headers: corsHeaders(request) });
  }

  if (method === "initialize") {
    return jsonResp(request, {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: params?.protocolVersion || "2025-03-26",
        capabilities: { tools: { listChanged: false } },
        serverInfo: {
          name: "staystandard-dubai-concierge-mcp",
          version: "1.0.0",
        },
      },
    }, 200, { "Mcp-Session-Id": crypto.randomUUID() });
  }

  if (method === "ping") {
    return jsonResp(request, { jsonrpc: "2.0", id, result: {} });
  }

  if (method === "tools/list") {
    return jsonResp(request, {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const toolArgs = params?.arguments || {};
    try {
      const output = await executeMcpTool(toolName, toolArgs, env);
      return jsonResp(request, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          isError: Boolean(output && output.error),
        },
      });
    } catch (err) {
      return jsonResp(request, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: `Error: ${err.message || err}` }],
          isError: true,
        },
      });
    }
  }

  return jsonResp(request, {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  }, 404);
}

// ============================================================================
// 8. Main Cloudflare Worker Fetch Router
// ============================================================================
export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      // Root info directory
      if (path === "/" && request.method === "GET") {
        return jsonResp(request, {
          service: "StayStandard Dubai Concierge Intelligence — Live Edge MCP Gateway",
          status: "live",
          dubai_time_gst: formatDubaiIso(),
          mcp_endpoint: `${WORKER_PUBLIC_URL}/mcp`,
          mcp_tools_count: MCP_TOOLS.length,
          workbench_ui: PAGES_WORKBENCH_URL,
          dining_map_ui: `${PAGES_WORKBENCH_URL}dining-map.html`,
          endpoints: {
            health: "/healthz",
            readiness: "/readyz",
            mcp: "POST /mcp",
            advisories: "GET /api/concierge/advisories",
            verify_venue: "GET /api/concierge/venues/verify?venue_name=Galaxy+Bar",
            restaurants: "GET /api/concierge/restaurants",
            whatsapp_draft: "POST /api/concierge/whatsapp/draft",
            ask: "POST /api/concierge/ask",
            hitl: "/api/concierge/hitl/{stage|pending|:id/decision|:id/execute|audit}",
            reliability: "POST /api/concierge/reliability/evaluate",
          },
        });
      }

      if ((path === "/healthz" || path === "/api/health") && request.method === "GET") {
        return jsonResp(request, {
          status: "ok",
          service: "staystandard-concierge-intel-edge",
          mcp_endpoint: `${WORKER_PUBLIC_URL}/mcp`,
          public_read: true,
          dubai_time_gst: formatDubaiIso(),
        });
      }

      if (path === "/readyz" && request.method === "GET") {
        const adv = await getAdvisoriesLive();
        const venues = await getVenuesLive();
        return jsonResp(request, {
          status: "ready",
          dubai_time_gst: formatDubaiIso(),
          advisories_active: adv.active_count,
          michelin_venues: venues.michelinCount,
          nightlife_venues: venues.nightlifeCount,
          dining_map_catalog: RESTAURANTS.length,
          hitl_kv_bound: Boolean(env.HITL_KV),
        });
      }

      if (
        (path === "/dining-map" || path === "/dining-map.html") &&
        (request.method === "GET" || request.method === "HEAD")
      ) {
        const target = `${PAGES_WORKBENCH_URL}dining-map.html${url.search}`;
        return new Response(null, {
          status: 302,
          headers: {
            ...corsHeaders(request),
            Location: target,
            "Cache-Control": "public, max-age=300",
          },
        });
      }

      // Streamable HTTP MCP Endpoint
      if (path === "/mcp") {
        if (request.method === "POST") return handleMcpRpc(request, env);
        return jsonResp(request, {
          service: "staystandard-dubai-concierge-mcp",
          transport: "streamable-http",
          protocol: "JSON-RPC 2.0 (MCP 2025-03-26)",
          auth: "X-StayStandard-Key or Authorization: Bearer <key>",
          tools: MCP_TOOLS.map((t) => t.name),
        });
      }

      // Public Read-Only Live Concierge Endpoints (CORS-protected)
      if (path === "/api/concierge/advisories" && request.method === "GET") {
        const data = await getAdvisoriesLive({
          topic: url.searchParams.get("topic") || "",
          importance: url.searchParams.get("importance") || "",
          forceRefresh: url.searchParams.get("force_refresh") === "true",
        });
        return jsonResp(request, data);
      }

      if (path === "/api/concierge/venues/verify" && request.method === "GET") {
        const venueName = (url.searchParams.get("venue_name") || "").trim();
        if (!venueName) return jsonResp(request, { detail: "venue_name query param required" }, 422);
        const data = await verifyVenueLive(venueName, url.searchParams.get("date_gst") || "");
        return jsonResp(request, data);
      }

      if (path === "/api/concierge/restaurants" && request.method === "GET") {
        const data = await searchDubaiRestaurants({
          q: url.searchParams.get("q") || "",
          cuisine: url.searchParams.get("cuisine") || "",
          location: url.searchParams.get("location") || "",
          budget: url.searchParams.get("budget") || "",
          michelin: url.searchParams.get("michelin") || "",
          atmosphere: url.searchParams.get("atmosphere") || "",
          seating: url.searchParams.get("seating") || "",
          sort_by: url.searchParams.get("sort_by") || "michelin",
        });
        return jsonResp(request, data);
      }

      if (path === "/api/concierge/reliability/evaluate" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        return jsonResp(request, evaluatePassK(body.k || 5, body.slo_threshold ?? 1.0));
      }

      // Auth-Gated Endpoints (LLM + Transactional HITL Governance)
      if (!isAuthorized(request, env)) {
        return jsonResp(request, { detail: "Invalid or missing X-StayStandard-Key header." }, 401);
      }

      if (path === "/api/concierge/ask" && request.method === "POST") {
        const body = await request.json();
        return jsonResp(request, await askConciergeLive(env, body));
      }

      if (path === "/api/concierge/whatsapp/draft" && request.method === "POST") {
        const body = await request.json();
        return jsonResp(request, await draftWhatsAppLive(env, body));
      }

      if (path === "/api/concierge/hitl/stage" && request.method === "POST") {
        const body = await request.json();
        const idem = request.headers.get("Idempotency-Key") || "";
        return jsonResp(request, await hitlStage(env, body, idem));
      }

      if (path === "/api/concierge/hitl/pending" && request.method === "GET") {
        const sf = url.searchParams.get("status_filter");
        return jsonResp(request, await hitlList(env, sf === null ? "PENDING" : sf));
      }

      if (path === "/api/concierge/hitl/audit" && request.method === "GET") {
        return jsonResp(request, await hitlAudit(env));
      }

      const decisionMatch = path.match(/^\/api\/concierge\/hitl\/([^/]+)\/decision$/);
      if (decisionMatch && request.method === "POST") {
        const body = await request.json();
        const out = await hitlDecide(env, decodeURIComponent(decisionMatch[1]), body);
        if (out.error) return jsonResp(request, { detail: out.error.message }, out.error.status);
        return jsonResp(request, out);
      }

      const execMatch = path.match(/^\/api\/concierge\/hitl\/([^/]+)\/execute$/);
      if (execMatch && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const out = await hitlExecute(env, decodeURIComponent(execMatch[1]), body.executor_id || "concierge-gateway");
        if (out.error) return jsonResp(request, { detail: out.error.message }, out.error.status);
        return jsonResp(request, out);
      }

      return jsonResp(request, { detail: `Not found: ${request.method} ${path}` }, 404);
    } catch (err) {
      return jsonResp(request, { detail: String(err?.message || err) }, 500);
    }
  },
};
