// magpie-portal-hub — 请求记录 + 分类/图标模块
//
// 需求2：定期扫描经过插件访问 Magpie 的请求并记录，允许用户编辑分类请求内容
//      （重命名、更换图标等）。
//
// 设计：反代层（proxy.mjs）每转发一个请求 → 调 recordCall() 追加一行 JSONL。
// 记录存 .cache/magpie/portal-hub-requests.jsonl（按 key 维度聚合）。
// 分类/图标编辑沿用 novel-sound 验证过的做法：
//   改 .cache/magpie/agents-state.json 里对应 agent 条目的 name / icon，
//   图标文件放 .config/magpie/icons/<md5>.png 并注册 plugin-icons.json。

import { existsSync, mkdirSync, appendFileSync, writeFileSync, readFileSync, renameSync, copyFileSync, openSync, readSync, closeSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import os from "node:os";

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CACHE = join(HOME, ".cache", "magpie");
const MAGPIE_CONFIG = join(HOME, ".config", "magpie");
const REQUESTS_JSONL = join(MAGPIE_CACHE, "portal-hub-requests.jsonl");
const AGENTS_STATE = join(MAGPIE_CACHE, "agents-state.json");
const ICONS_DIR = join(MAGPIE_CONFIG, "icons");
const PLUGIN_ICONS = join(MAGPIE_CONFIG, "plugin-icons.json");

export function log(msg) {
  try { console.log(`[portal-hub] ${new Date().toISOString()} ${msg}`); } catch {}
}

function readJson(path) {
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return null; }
}

function writeJsonAtomic(path, obj) {
  const tmp = path + ".tmp";
  writeFileSync(tmp, JSON.stringify(obj, null, 2));
  renameSync(tmp, path);
}

// ---------- 请求记录 ----------

// 反代每转发一个请求调一次。keyInfo = { id, name }（validateKey 返回）。
export function recordCall(entry) {
  try {
    mkdirSync(MAGPIE_CACHE, { recursive: true });
    const row = {
      t: new Date().toISOString(),
      keyId: entry.keyId || null,
      keyName: entry.keyName || null,
      model: entry.model || "",
      status: entry.status ?? 0,
      ms: entry.ms ?? 0,
      in: entry.inTokens ?? 0,
      out: entry.outTokens ?? 0,
      ua: entry.userAgent || "",
      ip: entry.ip || "",
      path: entry.path || "",
    };
    appendFileSync(REQUESTS_JSONL, JSON.stringify(row) + "\n");
  } catch (e) { log(`记录请求失败: ${e?.message}`); }
}

// 读文件末尾若干字节（JSONL 可能很大）
function tailBytes(path, bytes) {
  try {
    const size = existsSync(path) ? readFileSync(path).length : 0;
    const fd = openSync(path, "r");
    try {
      const start = Math.max(0, size - bytes);
      const len = size - start;
      const buf = Buffer.alloc(len);
      readSync(fd, buf, 0, len, start);
      return buf.toString("utf8");
    } finally { closeSync(fd); }
  } catch { return ""; }
}

// 最近调用（面板用）
export function recentCalls(limit = 30) {
  if (!existsSync(REQUESTS_JSONL)) return [];
  const lines = tailBytes(REQUESTS_JSONL, 128 * 1024).split("\n").filter(Boolean);
  const rows = [];
  for (const line of lines) {
    try {
      const j = JSON.parse(line);
      if (j && j.t) rows.push(j);
    } catch {}
  }
  rows.sort((a, b) => (a.t < b.t ? 1 : -1));
  return rows.slice(0, limit);
}

// 清空面板日志（只清插件自己的请求记录，不动 Magpie usage.jsonl）
export function clearRequests() {
  try {
    if (existsSync(REQUESTS_JSONL)) writeFileSync(REQUESTS_JSONL, "");
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e?.message };
  }
}

// ---------- 分类 / 图标编辑 ----------

// 安装图标到 magpie 缓存，返回 hash。iconData = PNG Buffer 或 dataURL。
export function installIcon(iconData) {
  try {
    let bytes;
    if (typeof iconData === "string" && iconData.startsWith("data:")) {
      const b64 = iconData.split(",")[1] || "";
      bytes = Buffer.from(b64, "base64");
    } else if (Buffer.isBuffer(iconData)) {
      bytes = iconData;
    } else {
      return { ok: false, error: "图标数据格式不认识" };
    }
    mkdirSync(ICONS_DIR, { recursive: true });
    const hash = createHash("md5").update(bytes).digest("hex");
    const dst = join(ICONS_DIR, `${hash}.png`);
    if (!existsSync(dst)) writeFileSync(dst, bytes);
    // 注册映射（plugin-icons.json：hash -> "file:<hash>.png"）
    const map = readJson(PLUGIN_ICONS) || {};
    if (map[hash] !== `file:${hash}.png`) {
      map[hash] = `file:${hash}.png`;
      writeJsonAtomic(PLUGIN_ICONS, map);
    }
    return { ok: true, hash, ref: `file:${hash}.png` };
  } catch (e) {
    return { ok: false, error: e?.message };
  }
}

// 设置某 agent 的图标（agentId 如 curl / phone / dart）
export function setAgentIcon(agentId, iconRef) {
  const agentsState = readJson(AGENTS_STATE);
  if (!agentsState || !Array.isArray(agentsState?.state?.agents)) {
    return { ok: false, error: "agents-state.json 结构不认识，未改动" };
  }
  let changed = false;
  let found = false;
  for (const a of agentsState.state.agents) {
    if (a && a.id === agentId) {
      found = true;
      if (a.icon !== iconRef) {
        if (!changed) backupAgentsState();
        a.icon = iconRef;
        changed = true;
      }
    }
  }
  if (!found) {
    if (!changed) backupAgentsState();
    agentsState.state.agents.push({ id: agentId, name: agentId, icon: iconRef });
    changed = true;
  }
  if (changed) {
    writeJsonAtomic(AGENTS_STATE, agentsState);
    log(`agent 图标已更新: ${agentId}`);
  }
  return { ok: true, changed };
}

// 重命名某 agent
export function renameAgent(agentId, newName) {
  const agentsState = readJson(AGENTS_STATE);
  if (!agentsState || !Array.isArray(agentsState?.state?.agents)) {
    return { ok: false, error: "agents-state.json 结构不认识，未改动" };
  }
  let changed = false;
  for (const a of agentsState.state.agents) {
    if (a && a.id === agentId && a.name !== newName) {
      backupAgentsState();
      a.name = newName;
      changed = true;
    }
  }
  if (changed) writeJsonAtomic(AGENTS_STATE, agentsState);
  return { ok: true, changed };
}

function backupAgentsState() {
  try {
    const day = new Date().toISOString().slice(0, 10);
    copyFileSync(AGENTS_STATE, join(MAGPIE_CACHE, `agents-state.json.bak-portal-${day}`));
  } catch {}
}
