const { createClient } = require("@supabase/supabase-js");
const crypto = require("crypto");

function adminClient() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error("Server Supabase environment variables are missing.");
  return createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
function signature(payload) {
  return crypto.createHmac("sha256", process.env.INVITE_REWARDS_ADMIN_PASSWORD).update(payload).digest("base64url");
}
function makeSession() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 60 * 60 * 1000 })).toString("base64url");
  return `${payload}.${signature(payload)}`;
}
function validSession(token) {
  if (!token || !process.env.INVITE_REWARDS_ADMIN_PASSWORD) return false;
  const parts = token.split(".");
  if (parts.length !== 2 || !safeEqual(parts[1], signature(parts[0]))) return false;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return Number(payload.exp) > Date.now();
  } catch { return false; }
}
function cookies(req) {
  return Object.fromEntries(String(req.headers.cookie || "").split(";").map(part => {
    const i = part.indexOf("=");
    return i < 0 ? ["", ""] : [part.slice(0, i).trim(), decodeURIComponent(part.slice(i + 1).trim())];
  }).filter(([k]) => k));
}
function requireAdmin(req) {
  const token = cookies(req).invite_rewards_admin;
  if (!validSession(token)) return { error: "Admin password required. Please sign in again.", status: 401 };
  return { supabase: adminClient() };
}
function method(req, allowed) {
  if (!allowed.includes(req.method)) return { status: 405, body: { error: "Method not allowed." } };
  return null;
}
module.exports = { adminClient, requireAdmin, method, safeEqual, makeSession };
