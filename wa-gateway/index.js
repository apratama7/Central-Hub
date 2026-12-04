// WhatsApp gateway (QR login) for Central Hub.
//
// WARNING: uses the WhatsApp Web protocol unofficially (Baileys).
// Use a dedicated number, not your main personal one. WhatsApp may block the number.
//
// API (all calls need header x-api-key = WA_GATEWAY_TOKEN), listens on 127.0.0.1 only:
//   GET  /status  -> { state: connecting|qr|connected|logged_out, qr?: dataURL, me?: {...} }
//   POST /send    -> body { to: "628xxx", text: "..." }  or  { jid: "<chat jid>", text: "..." } (reply)
//   POST /logout  -> log out, delete the session, then show a new QR
//   GET  /inbox   -> { messages: [{ id, jid, number, text, ts }] } incoming direct text messages since the
//                    last call (max 100 kept). Central Hub polls this for chat commands (APPROVE P-xxxx).

import http from "node:http";
import { rm } from "node:fs/promises";
import { timingSafeEqual } from "node:crypto";
import makeWASocket, {
  Browsers,
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
} from "@whiskeysockets/baileys";
import pino from "pino";
import QRCode from "qrcode";

const PORT = Number(process.env.WA_GATEWAY_PORT || 3100);
const HOST = process.env.WA_GATEWAY_HOST || "127.0.0.1";
const TOKEN = process.env.WA_GATEWAY_TOKEN || "";
const AUTH_DIR = process.env.WA_AUTH_DIR || new URL("./auth", import.meta.url).pathname;
const MIN_SEND_INTERVAL_MS = Number(process.env.WA_MIN_SEND_INTERVAL_MS || 1500);

if (TOKEN.length < 16) {
  console.error("WA_GATEWAY_TOKEN must be set (at least 16 characters)");
  process.exit(1);
}

const logger = pino({ level: process.env.LOG_LEVEL || "warn" });
let sock = null;
let state = "connecting";
let qrDataUrl = null;
let me = null;
let lastError = null;
let lastSend = 0;
let retry = 0;
const inbox = [];
const INBOX_MAX = 100;

function messageText(m) {
  const msg = m?.message || {};
  return msg.conversation || msg.extendedTextMessage?.text || "";
}

// Phone number of a direct chat. Baileys 7 may address chats by LID (@lid); the phone number then
// comes in remoteJidAlt / senderPn. Without a phone number the hub cannot check its allowlist.
function phoneOf(key) {
  for (const j of [key?.remoteJid, key?.remoteJidAlt, key?.senderPn]) {
    if (j && String(j).endsWith("@s.whatsapp.net")) return String(j).split("@")[0].split(":")[0];
  }
  return "";
}

async function start() {
  const { state: auth, saveCreds } = await useMultiFileAuthState(AUTH_DIR);
  let version;
  try {
    ({ version } = await fetchLatestBaileysVersion());
  } catch {
    version = undefined; // use the library's built-in default
  }
  sock = makeWASocket({
    auth,
    version,
    logger,
    browser: Browsers.ubuntu("Central Hub"),
    markOnlineOnConnect: false,
    syncFullHistory: false,
  });
  sock.ev.on("creds.update", saveCreds);
  sock.ev.on("messages.upsert", ({ messages, type }) => {
    if (type !== "notify") return;
    for (const m of messages || []) {
      const jid = m?.key?.remoteJid || "";
      // direct chats only: no groups, broadcasts, status updates or our own messages
      if (m?.key?.fromMe || !jid || jid.endsWith("@g.us") || jid.endsWith("@broadcast") || jid === "status@broadcast") continue;
      const text = messageText(m).trim();
      if (!text || text.length > 500) continue;
      inbox.push({ id: m.key.id, jid, number: phoneOf(m.key), text, ts: Number(m.messageTimestamp || 0) });
      if (inbox.length > INBOX_MAX) inbox.shift();
    }
  });
  sock.ev.on("connection.update", async (u) => {
    if (u.qr) {
      state = "qr";
      qrDataUrl = await QRCode.toDataURL(u.qr, { margin: 1, width: 300 });
    }
    if (u.connection === "open") {
      state = "connected";
      qrDataUrl = null;
      retry = 0;
      lastError = null;
      const id = sock.user?.id || "";
      me = { number: id.split(":")[0].split("@")[0], name: sock.user?.name || "" };
      console.log(`WhatsApp connected as ${me.number}`);
    }
    if (u.connection === "close") {
      const code = u.lastDisconnect?.error?.output?.statusCode;
      lastError = u.lastDisconnect?.error?.message || null;
      me = null;
      if (code === DisconnectReason.loggedOut) {
        state = "logged_out";
        await rm(AUTH_DIR, { recursive: true, force: true });
        console.log("Session logged out. Generating a new QR...");
        setTimeout(start, 2000);
      } else {
        state = "connecting";
        retry += 1;
        const wait = Math.min(60_000, 2000 * 2 ** Math.min(retry, 5));
        console.log(`Connection closed (code ${code}), reconnecting in ${wait / 1000}s`);
        setTimeout(start, wait);
      }
    }
  });
}

function authorized(req) {
  const got = Buffer.from(String(req.headers["x-api-key"] || ""));
  const want = Buffer.from(TOKEN);
  return got.length === want.length && timingSafeEqual(got, want);
}

function reply(res, code, obj) {
  res.writeHead(code, { "content-type": "application/json" });
  res.end(JSON.stringify(obj));
}

async function readJson(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 64_000) throw new Error("body too large");
  }
  return body ? JSON.parse(body) : {};
}

const server = http.createServer(async (req, res) => {
  try {
    if (!authorized(req)) return reply(res, 401, { error: "unauthorized" });

    if (req.method === "GET" && req.url === "/status") {
      return reply(res, 200, { state, qr: state === "qr" ? qrDataUrl : undefined, me, error: lastError });
    }

    if (req.method === "POST" && req.url === "/send") {
      if (state !== "connected") return reply(res, 409, { error: `WhatsApp is not connected (state: ${state})` });
      const { to, jid, text } = await readJson(req);
      let target = null;
      if (jid && /^[0-9A-Za-z.:_-]+@(s\.whatsapp\.net|lid)$/.test(String(jid))) {
        target = String(jid); // reply into an existing direct chat
      } else {
        const number = String(to || "").replace(/\D/g, "");
        if (number.length < 8) return reply(res, 400, { error: "to (or jid) and text are required" });
        const [check] = await sock.onWhatsApp(number);
        if (!check?.exists) return reply(res, 404, { error: `number ${number} is not registered on WhatsApp` });
        target = check.jid;
      }
      if (!text) return reply(res, 400, { error: "text is required" });
      // Pause between messages so they do not look like spam
      const wait = lastSend + MIN_SEND_INTERVAL_MS - Date.now();
      if (wait > 0) await new Promise((r) => setTimeout(r, wait));
      lastSend = Date.now();
      const sent = await sock.sendMessage(target, { text: String(text).slice(0, 4000) });
      return reply(res, 200, { ok: true, id: sent?.key?.id });
    }

    if (req.method === "GET" && req.url === "/inbox") {
      return reply(res, 200, { messages: inbox.splice(0, inbox.length) });
    }

    if (req.method === "POST" && req.url === "/logout") {
      if (sock && state === "connected") await sock.logout().catch(() => {});
      else {
        await rm(AUTH_DIR, { recursive: true, force: true });
        sock?.end?.(undefined);
      }
      state = "logged_out";
      return reply(res, 200, { state });
    }

    reply(res, 404, { error: "not found" });
  } catch (e) {
    reply(res, 500, { error: String(e?.message || e) });
  }
});

server.listen(PORT, HOST, () => console.log(`wa-gateway listening on http://${HOST}:${PORT}`));
start().catch((e) => {
  lastError = String(e?.message || e);
  console.error("Failed to start WhatsApp:", e);
});
