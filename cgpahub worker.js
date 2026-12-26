// CGPAHub backend: a Cloudflare Worker that talks to a D1 database.
//
// It does three things:
//   POST /login  checks the Turnstile token, creates or checks the student's PIN, returns saved marks
//   POST /save   saves one semester's grades and calculated GPA / CGPA
//   POST /marks  returns all saved semesters of the logged in student
//
// Settings needed (Worker > Settings > Variables and Secrets, and Bindings):
//   TURNSTILE_SECRET  (Secret)  your Turnstile secret key
//   SESSION_SECRET    (Secret)  any long random text, e.g. 40 random characters
//   ALLOWED_ORIGIN    (Text)    https://cyuvarajsamynath-max.github.io   (add more with commas)
//   DB                (D1 binding) the database named cgpahub

const GRADES = ["O", "A+", "A", "B+", "B", "C", "U"];
const SESSION_DAYS = 7;
const MAX_FAILS = 5;       // wrong PINs allowed
const LOCK_MINUTES = 15;   // lock time after too many wrong PINs
const enc = new TextEncoder();

export default {
  async fetch(request, env) {
    const origins = String(env.ALLOWED_ORIGIN || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
    const origin = request.headers.get("Origin") || "";
    const allowed = origins.includes(origin);

    const cors = {
      "Access-Control-Allow-Origin": allowed ? origin : (origins[0] || ""),
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Vary": "Origin"
    };
    const reply = function (data, status) {
      return new Response(JSON.stringify(data), {
        status: status || 200,
        headers: Object.assign({ "Content-Type": "application/json" }, cors)
      });
    };

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (!allowed) return reply({ success: false, error: "origin" }, 403);
    if (request.method !== "POST") return reply({ success: false, error: "method" }, 405);

    const text = await request.text();
    if (text.length > 20000) return reply({ success: false, error: "too_big" }, 413);
    let body;
    try { body = JSON.parse(text); } catch (e) { body = null; }
    if (!body || typeof body !== "object") return reply({ success: false, error: "json" }, 400);

    try {
      const path = new URL(request.url).pathname;
      if (path === "/login") return await login(body, request, env, reply);
      if (path === "/save") return await save(body, request, env, reply);
      if (path === "/marks") return await marks(request, env, reply);
      return reply({ success: false, error: "not_found" }, 404);
    } catch (e) {
      return reply({ success: false, error: "server" }, 500);
    }
  }
};

// ---------- Login ----------
async function login(body, request, env, reply) {
  const name = String(body.name || "").trim().replace(/\s+/g, " ");
  const roll = String(body.roll || "").trim().toUpperCase();
  const pin = String(body.pin || "");

  if (!/^[A-Za-z][A-Za-z .'-]{1,39}$/.test(name) || !/^[A-Z0-9-]{3,20}$/.test(roll) || !/^\d{4,6}$/.test(pin)) {
    return reply({ success: false, error: "invalid" }, 400);
  }
  if (!(await checkTurnstile(body.token, request, env))) {
    return reply({ success: false, error: "bot" }, 403);
  }

  const now = new Date().toISOString();
  const row = await env.DB.prepare("SELECT * FROM students WHERE roll = ?").bind(roll).first();
  let studentName = name;
  let isNew = false;

  if (!row) {
    // First time: create the student with this PIN
    const salt = randomHex(16);
    const hash = await hashPin(pin, salt, env);
    await env.DB.prepare(
      "INSERT INTO students (roll, name, pin_salt, pin_hash, fails, locked_until, created_at, last_login) VALUES (?, ?, ?, ?, 0, NULL, ?, ?)"
    ).bind(roll, name, salt, hash, now, now).run();
    isNew = true;
  } else {
    if (row.locked_until && row.locked_until > now) {
      const minutes = Math.max(1, Math.ceil((new Date(row.locked_until) - new Date(now)) / 60000));
      return reply({ success: false, error: "locked", minutes: minutes }, 423);
    }
    const hash = await hashPin(pin, row.pin_salt, env);
    if (!sameText(hash, row.pin_hash)) {
      const fails = (row.fails || 0) + 1;
      if (fails >= MAX_FAILS) {
        const until = new Date(Date.now() + LOCK_MINUTES * 60000).toISOString();
        await env.DB.prepare("UPDATE students SET fails = 0, locked_until = ? WHERE roll = ?").bind(until, roll).run();
        return reply({ success: false, error: "locked", minutes: LOCK_MINUTES }, 423);
      }
      await env.DB.prepare("UPDATE students SET fails = ? WHERE roll = ?").bind(fails, roll).run();
      return reply({ success: false, error: "wrong_pin", triesLeft: MAX_FAILS - fails }, 401);
    }
    await env.DB.prepare("UPDATE students SET fails = 0, locked_until = NULL, last_login = ? WHERE roll = ?").bind(now, roll).run();
    studentName = row.name;
  }

  return reply({
    success: true,
    isNew: isNew,
    name: studentName,
    roll: roll,
    session: await makeSession(roll, env),
    results: await loadResults(env, roll)
  });
}

// ---------- Save one semester ----------
async function save(body, request, env, reply) {
  const roll = await readSession(request, env);
  if (!roll) return reply({ success: false, error: "session" }, 401);

  const semester = Number(body.semester);
  if (!Number.isInteger(semester) || semester < 1 || semester > 8) {
    return reply({ success: false, error: "semester" }, 400);
  }

  const data = cleanData(body.data);
  const prev = num(body.prev, 10);
  const empty = !data || (Object.keys(data.grades).length === 0 && data.extras.length === 0);

  if (empty && prev === null) {
    await env.DB.prepare("DELETE FROM results WHERE roll = ? AND semester = ?").bind(roll, semester).run();
    return reply({ success: true, deleted: true });
  }

  const json = JSON.stringify(data || { grades: {}, electives: {}, extras: [] });
  await env.DB.prepare(
    "INSERT INTO results (roll, semester, data, gpa, prev_cgpa, new_cgpa, credits, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) " +
    "ON CONFLICT(roll, semester) DO UPDATE SET data = excluded.data, gpa = excluded.gpa, prev_cgpa = excluded.prev_cgpa, " +
    "new_cgpa = excluded.new_cgpa, credits = excluded.credits, updated_at = excluded.updated_at"
  ).bind(roll, semester, json, num(body.gpa, 10), prev, num(body.newCgpa, 10), num(body.credits, 60), new Date().toISOString()).run();

  return reply({ success: true });
}

// ---------- Get all saved semesters ----------
async function marks(request, env, reply) {
  const roll = await readSession(request, env);
  if (!roll) return reply({ success: false, error: "session" }, 401);
  return reply({ success: true, results: await loadResults(env, roll) });
}

async function loadResults(env, roll) {
  const out = await env.DB.prepare(
    "SELECT semester, data, gpa, prev_cgpa, new_cgpa, credits, updated_at FROM results WHERE roll = ? ORDER BY semester"
  ).bind(roll).all();
  return (out.results || []).map(function (r) {
    let parsed = { grades: {}, electives: {}, extras: [] };
    try { parsed = JSON.parse(r.data); } catch (e) {}
    return { semester: r.semester, data: parsed, prev: r.prev_cgpa, gpa: r.gpa, newCgpa: r.new_cgpa, credits: r.credits, updatedAt: r.updated_at };
  });
}

// ---------- Checking what the browser sends ----------
function cleanData(data) {
  if (!data || typeof data !== "object") return null;
  const grades = {};
  const electives = {};
  Object.entries(data.grades || {}).forEach(function (pair) {
    if (pair[0].length <= 40 && GRADES.includes(pair[1])) grades[pair[0]] = pair[1];
  });
  Object.entries(data.electives || {}).forEach(function (pair) {
    if (pair[0].length <= 40 && typeof pair[1] === "string" && pair[1].length <= 40) electives[pair[0]] = pair[1];
  });
  const extras = [];
  (Array.isArray(data.extras) ? data.extras.slice(0, 20) : []).forEach(function (x) {
    if (!x || typeof x !== "object") return;
    const credits = Number(x.credits);
    extras.push({
      name: String(x.name || "").slice(0, 60),
      credits: [1, 2, 3, 4].includes(credits) ? credits : 3,
      grade: GRADES.includes(x.grade) ? x.grade : ""
    });
  });
  return { grades: grades, electives: electives, extras: extras };
}

function num(value, max) {
  if (value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 && n <= max ? Math.round(n * 100) / 100 : null;
}

// ---------- Turnstile ----------
async function checkTurnstile(token, request, env) {
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) return false;
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) form.append("remoteip", ip);
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
  const data = await res.json();
  return data.success === true;
}

// ---------- PIN scrambling ----------
async function hashPin(pin, saltHex, env) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pin + ":" + env.SESSION_SECRET), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations: 100000 },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

// ---------- Login sessions (signed text that expires after 7 days) ----------
async function makeSession(roll, env) {
  const payload = b64url(enc.encode(JSON.stringify({ roll: roll, exp: Date.now() + SESSION_DAYS * 86400000 })));
  return payload + "." + (await sign(payload, env));
}

async function readSession(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const expected = await sign(parts[0], env);
  if (!sameText(expected, parts[1])) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    if (typeof data.roll === "string" && data.exp > Date.now()) return data.roll;
  } catch (e) {}
  return null;
}

async function sign(text, env) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(text))));
}

// ---------- Small helpers ----------
function sameText(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function randomHex(bytes) { return bytesToHex(crypto.getRandomValues(new Uint8Array(bytes))); }
function bytesToHex(bytes) { return Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(""); }
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function b64url(bytes) {
  let s = "";
  bytes.forEach(function (b) { s += String.fromCharCode(b); });
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64url(text) {
  const s = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
