// magpie-portal-hub — 模型扫描 + 白名单模块
//
// 两件事：
//   ① 扫描 Magpie 已启用的供应商模型，带上图1那种徽标元数据
//      （free=免费 / rate=倍率 / context=上下文 → "免费"、"0.5×"、"1M"）
//      数据源：.cache/magpie/providers-state.json 里供应商的 chosen 模型条目
//      （/v1/models 只有路由组，没有这些徽标，故不靠它拿元数据）
//   ② 维护模型白名单：用户在面板勾选哪些模型可走本隧道；反代层强制校验
//
// 白名单持久化到 .cache/magpie/portal-hub-config.json（绝不放插件目录）

import { existsSync, mkdirSync, writeFileSync, readFileSync, renameSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { join } from "node:path";
import os from "node:os";

const HOME = process.env.USERPROFILE || os.homedir();
const MAGPIE_CACHE = join(HOME, ".cache", "magpie");
const PROVIDERS_STATE = join(MAGPIE_CACHE, "providers-state.json");
const CONFIG_FILE = join(MAGPIE_CACHE, "portal-hub-config.json");
const GATEWAY = `http://127.0.0.1:${Number(process.env.PORTAL_HUB_GATEWAY_PORT || 3425)}`;

export function log(msg) {
  try { console.log(`[portal-hub] ${new Date().toISOString()} ${msg}`); } catch {}
}

function readJson(path) {
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return null; }
}

function writeJsonAtomic(path, obj) {
  mkdirSync(MAGPIE_CACHE, { recursive: true });
  const tmp = path + ".tmp";
  writeFileSync(tmp, JSON.stringify(obj, null, 2));
  renameSync(tmp, path);
}

// ---------- 配置（白名单 + 永久域名） ----------

export function loadConfig() {
  const c = readJson(CONFIG_FILE) || {};
  return {
    allowedModels: Array.isArray(c.allowedModels) ? c.allowedModels : [],
    permanentDomain: typeof c.permanentDomain === "string" ? c.permanentDomain : "",
    // 是否只允许白名单模型（false = 放行全部，方便初次使用）
    enforceWhitelist: c.enforceWhitelist !== false,
    // 隧道模式：auto = 永久域名或 cloudflared；gradio = 实验性的 Gradio 临时隧道
    tunnelMode: c.tunnelMode === "gradio" ? "gradio" : "auto",
  };
}

export function saveConfig(cfg) {
  writeJsonAtomic(CONFIG_FILE, cfg);
}

// ---------- 模型元数据抽取 ----------

// 上下文长度 → 短标签（1048576 → "1M"，200000 → "200K"）
export function ctxLabel(n) {
  if (!Number.isFinite(n) || n <= 0) return "";
  if (n >= 1_000_000) return `${Math.round(n / 1_000_000)}M`;
  if (n >= 1000) return `${Math.round(n / 1000)}K`;
  return String(n);
}

// 倍率 → 短标签（0.5 → "0.5×"，1 → "1×"）
function rateLabel(r) {
  if (!Number.isFinite(r)) return "";
  return `${r}×`;
}

// 从 providers-state.json 抽出所有可用模型 + 徽标元数据。
// 供应商模型条目关键字段（已实测确认）：
//   id, name, free(bool), rate(float 倍率), context(int 上下文), output, on(bool 是否启用)
// 路由组模型（auto/xxx、group/xxx）单独从 /v1/models 补充。
export async function scanModels() {
  const out = [];
  const seen = new Set();

  // ① 供应商模型（带 free/rate/context 徽标）
  // 结构（实测）：provider.models = { <modelId>: {id,name,free,rate,context,output,on,...} },
  //             provider.chosen = [ 选中的 modelId 字符串 ]
  const ps = readJson(PROVIDERS_STATE);
  const providers = ps?.providers?.providers;
  if (Array.isArray(providers)) {
    for (const p of providers) {
      const pid = p?.id;
      const modelsMap = p?.models;
      const chosen = p?.chosen;
      if (!pid || !modelsMap || typeof modelsMap !== "object") continue;
      // 只列供应商已启用（on!==false）的模型；若 chosen 非空则只列选中的
      const chosenSet = Array.isArray(chosen) && chosen.length ? new Set(chosen.map(String)) : null;
      for (const [mid, m] of Object.entries(modelsMap)) {
        if (!m || typeof m !== "object") continue;
        if (m.on === false) continue;                 // 未启用
        if (chosenSet && !chosenSet.has(String(mid)) && !chosenSet.has(String(m.id))) continue;
        const rawId = m.id || mid;
        // 网关要求 provider/model 形式调用，白名单存这个规范形式
        const id = String(rawId).includes("/") ? rawId : `${pid}/${rawId}`;
        if (seen.has(id)) continue;
        seen.add(id);
        out.push({
          id,
          name: m.name || rawId,
          provider: pid,
          providerName: p.name || pid,
          free: m.free === true,
          rate: Number.isFinite(m.rate) ? m.rate : null,
          context: Number.isFinite(m.context) ? m.context : null,
          enabled: m.on !== false,
          badges: buildBadges(m),
        });
      }
    }
  }

  // ② 路由组模型（从网关 /v1/models，无 free/rate 徽标）
  const gw = await fetchGatewayModels();
  for (const m of gw) {
    if (seen.has(m.id)) continue;
    seen.add(m.id);
    out.push({
      id: m.id,
      name: m.display_name || m.id,
      provider: m.owned_by || "gateway",
      providerName: "路由组",
      free: false,
      rate: null,
      context: Number.isFinite(m.context_length) ? m.context_length : null,
      enabled: true,
      badges: m.context_length ? [ctxLabel(m.context_length)] : [],
    });
  }

  return out;
}

function buildBadges(m) {
  const b = [];
  if (m.free === true) b.push("免费");
  if (Number.isFinite(m.rate) && m.rate !== 1) b.push(rateLabel(m.rate));
  const c = ctxLabel(m.context);
  if (c) b.push(c);
  return b;
}

function fetchGatewayModels() {
  return new Promise((resolve) => {
    const req = httpRequest(`${GATEWAY}/v1/models`, { method: "GET", timeout: 5000 }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => {
        try {
          const j = JSON.parse(body);
          resolve(Array.isArray(j?.data) ? j.data : []);
        } catch { resolve([]); }
      });
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve([]));
    req.end();
  });
}

// ---------- 白名单校验（反代调用） ----------

// Magpie 原生开关（plugin options）的取值来源。index.mjs 在 init 时注入
// input.magpie 的 option()/options()，这里每次校验时实时读取（开关改动无需重启）。
let magpieOptions = null;
export function setOptionsSource(m) {
  magpieOptions = m && typeof m.option === "function" ? m : null;
}

function optionOn(key) {
  try { return magpieOptions ? !!magpieOptions.option("portal-hub", key) : false; }
  catch { return false; }
}

// 模型列表是否需要按白名单过滤（反代拦截 /v1/models 时用）。
// 与 isModelAllowed 保持一致：未强制白名单且无原生开关时，全部放行、不必过滤。
export function modelListRestricted(cfg = loadConfig()) {
  if (cfg.enforceWhitelist && cfg.allowedModels.length > 0) return true;
  if (optionOn("only_free") || optionOn("only_groups")) return true;
  return false;
}

// 判断某模型是否放行。网关可能用 `provider/model` 或裸 id，白名单也可能存任一形式。
// 统一按「去掉 provider 前缀后的裸 id」比对，兼容所有组合。
// 原生开关（Magpie 供应商卡片 → Plugin options）优先于白名单做进一步收窄：
//   only_free   只允许免费模型（providers-state 里 free:true）
//   only_groups 只允许路由组（auto/、group/ 前缀）
export function isModelAllowed(modelId, cfg = loadConfig()) {
  if (!cfg.enforceWhitelist) {
    // 即使不强制白名单，原生开关仍然生效（用户明确在 Magpie 里开了限制）
    if (!optionOn("only_free") && !optionOn("only_groups")) return true;
  }
  if (!modelId) return false;
  const bare = (s) => String(s).replace(/^[^/]+\//, "");
  const reqBare = bare(modelId);

  if (cfg.allowedModels.length > 0) {
    let listed = false;
    for (const a of cfg.allowedModels) {
      if (a === modelId || bare(a) === reqBare) { listed = true; break; }
    }
    if (!listed) return false;
  }
  if (optionOn("only_free") && !isFreeModel(modelId)) return false;
  if (optionOn("only_groups") && !/^(auto|group)\//.test(modelId)) return false;
  return true;
}

// 查某模型是否免费（读 providers-state.json 的 free 字段）
function isFreeModel(modelId) {
  try {
    const ps = readJson(PROVIDERS_STATE);
    const provs = ps?.providers?.providers;
    if (!Array.isArray(provs)) return false;
    const bare = String(modelId).replace(/^[^/]+\//, "");
    for (const p of provs) {
      const models = p?.models;
      if (!models || typeof models !== "object") continue;
      for (const [mid, m] of Object.entries(models)) {
        const id = m?.id || mid;
        if (String(id) === bare || String(mid) === bare) return m?.free === true;
      }
    }
  } catch {}
  return false;
}
