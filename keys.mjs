// magpie-portal-hub — 固定密钥模块
//
// 需求4：用户使用临时域名时不需要每次换 key，而是固定 key，仅点击「重新生成」时才换。
//
// 设计：插件**自签发** key（portal-hub key），存 .cache/magpie/portal-hub-keys.json。
// 客户端带 portal-hub key 访问隧道 → 反代校验 → 通过后**裸转发** 3425。
// （网关在 127.0.0.1 上不要求鉴权，只有 LAN/远程才要求 —— 所以反代本身就是鉴权边界，
//   反代转发时不需要再带任何网关 key。）
//
// 每个 portal-hub key = 一个「客户端身份」，供需求2 的分类/图标/用量统计按 key 维度聚合。
// 重新生成 = 换 secret，旧的立即失效。

import { existsSync, mkdirSync, writeFileSync, readFileSync, renameSync } from "node:fs";
import { randomBytes, createHash, randomUUID } from "node:crypto";
import { join } from "node:path";
import os from "node:os";

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CACHE = join(HOME, ".cache", "magpie");
const KEYS_FILE = join(MAGPIE_CACHE, "portal-hub-keys.json");

export function log(msg) {
  try { console.log(`[portal-hub] ${new Date().toISOString()} ${msg}`); } catch {}
}

// key 明文只在此文件（权限敏感）；hash 用于校验时避免明文比对（其实本地文件无所谓，但存 hash 更稳）
function genSecret() {
  return `ph-${randomBytes(24).toString("base64url")}`;
}

function secretHash(s) {
  return createHash("sha256").update(s).digest("hex");
}

export function loadKeys() {
  try {
    const arr = JSON.parse(readFileSync(KEYS_FILE, "utf8"));
    return Array.isArray(arr) ? arr : [];
  } catch { return []; }
}

export function saveKeys(keys) {
  mkdirSync(MAGPIE_CACHE, { recursive: true });
  const tmp = KEYS_FILE + ".tmp";
  writeFileSync(tmp, JSON.stringify(keys, null, 2));
  renameSync(tmp, KEYS_FILE);
}

// 列出 key（隐藏明文，给面板用）
export function listKeys() {
  return loadKeys().map((k) => ({
    id: k.id,
    name: k.name,
    masked: mask(k.secret),
    icon: k.icon || null,          // 客户端图标（dataURL，可选）
    createdAt: k.createdAt,
    lastUsed: k.lastUsed || null,
    callCount: k.callCount || 0,
  }));
}

export function mask(s) {
  if (typeof s !== "string" || s.length < 16) return "****";
  const head = s.slice(0, 12);
  const tail = s.slice(-8);
  return head + "*".repeat(Math.max(8, s.length - head.length - tail.length)) + tail;
}

// 签发一个新 key
export function createKey(name) {
  const keys = loadKeys();
  const k = {
    id: randomUUID().replace(/-/g, "").slice(0, 24),
    name: name || `客户端 ${keys.length + 1}`,
    secret: genSecret(),
    hash: null,
    createdAt: new Date().toISOString(),
    lastUsed: null,
    callCount: 0,
  };
  k.hash = secretHash(k.secret);
  keys.push(k);
  saveKeys(keys);
  log(`签发 key: ${k.name} (${k.id})`);
  return { id: k.id, name: k.name, secret: k.secret, masked: mask(k.secret) };
}

// 重新生成某 key 的 secret（旧 secret 立即失效）
export function regenerateKey(id) {
  const keys = loadKeys();
  const k = keys.find((x) => x.id === id);
  if (!k) return { ok: false, error: "key 不存在" };
  const secret = genSecret();
  k.secret = secret;
  k.hash = secretHash(secret);
  k.callCount = 0;
  k.lastUsed = null;
  saveKeys(keys);
  log(`重新生成 key: ${k.name} (${k.id})`);
  return { ok: true, id: k.id, secret, masked: mask(secret) };
}

// 重命名 key
export function renameKey(id, name) {
  const keys = loadKeys();
  const k = keys.find((x) => x.id === id);
  if (!k) return { ok: false, error: "key 不存在" };
  k.name = name || k.name;
  saveKeys(keys);
  return { ok: true };
}

// 设置客户端图标（dataURL 或 null 清除）
export function setKeyIcon(id, iconData) {
  const keys = loadKeys();
  const k = keys.find((x) => x.id === id);
  if (!k) return { ok: false, error: "key 不存在" };
  k.icon = iconData || null;
  saveKeys(keys);
  log(`客户端图标已更新: ${k.name}`);
  return { ok: true };
}

// 删除 key
export function deleteKey(id) {
  const keys = loadKeys().filter((x) => x.id !== id);
  saveKeys(keys);
  return { ok: true };
}

// 取明文（面板「复制完整」用）
export function getKeySecret(id) {
  const k = loadKeys().find((x) => x.id === id);
  return k?.secret || null;
}

// 校验：客户端带来的 key 是否有效。命中则更新用量，返回 key 条目（供请求记录归属）。
export function validateKey(provided) {
  if (!provided || typeof provided !== "string") return null;
  const keys = loadKeys();
  // 支持 "Bearer ph-xxx" 或裸 secret
  const token = provided.replace(/^Bearer\s+/i, "").trim();
  const k = keys.find((x) => x.secret === token || (x.hash && x.hash === secretHash(token)));
  if (!k) return null;
  k.lastUsed = new Date().toISOString();
  k.callCount = (k.callCount || 0) + 1;
  saveKeys(keys);
  return { id: k.id, name: k.name };
}

// 确保至少有一个 key（首次启动自动建一个「默认」）
export function ensureDefaultKey() {
  const keys = loadKeys();
  if (keys.length === 0) {
    createKey("默认客户端");
    log("已自动创建默认 key");
  }
}
