// magpie-portal-hub — 本地反代层（整个插件的鉴权与观测中枢）
//
// 职责（这是相对 novel-sound 新增的核心层）：
//   监听 127.0.0.1:3486（用户批准；env 可覆盖），cloudflared 隧道指向这里。
//   每个经过的请求：
//     ① 校验 portal-hub key（Authorization: Bearer ph-xxx 或 x-api-key / ?key=）
//        无效 → 401，并记录一次拒绝
//     ② 校验模型白名单（请求体 model 字段）
//        不在白名单 → 403，并记录
//     ③ 裸转发到真正网关 127.0.0.1:3425（网关在 localhost 不要求鉴权）
//        流式响应原样 pipe 回客户端（SSE 不能缓冲）
//     ④ 记录到 requests.jsonl（key 维度 + 模型 + 状态 + 耗时 + tokens）
//
// ⚠ 必须支持流式：AI 网关全是 SSE 流式响应，绝不能 await 完整 body 再回。

import { createServer, request as httpRequest } from "node:http";
import { PROXY_PORT, log } from "./tunnel.mjs";
import { validateKey } from "./keys.mjs";
import { isModelAllowed } from "./models.mjs";
import { recordCall } from "./requests.mjs";

const GATEWAY_HOST = "127.0.0.1";
// 上游网关端口；默认 3425（红线只读引用，不监听）。隔离测试可用 env 覆盖到假网关。
const GATEWAY_PORT = Number(process.env.PORTAL_HUB_GATEWAY_PORT || 3425);

let proxyServer = null;
let proxyError = null;

export function getProxyStatus() {
  return { running: !!proxyServer && !!proxyServer.listening, port: PROXY_PORT, error: proxyError };
}

// 从请求里抽取 portal-hub key（兼容多种客户端习惯）
function extractKey(req, url) {
  const h = req.headers || {};
  if (h.authorization) return String(h.authorization);
  if (h["x-api-key"]) return String(h["x-api-key"]);
  if (h["x-goog-api-key"]) return String(h["x-goog-api-key"]);
  if (url.searchParams.get("key")) return url.searchParams.get("key");
  return null;
}

// 从请求体里读 model 字段（需缓冲 body；对 chat/completions 等小体积 JSON 安全）
function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 5 * 1024 * 1024) { resolve(Buffer.concat(chunks)); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", () => resolve(Buffer.concat(chunks)));
  });
}

// 尝试从 body 解析 model
function parseModel(bodyBuf) {
  try {
    const j = JSON.parse(bodyBuf.toString("utf8"));
    return typeof j?.model === "string" ? j.model : "";
  } catch { return ""; }
}

function sendJson(res, status, obj) {
  if (res.headersSent) return;
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

export function startProxy(attempt = 0) {
  if (proxyServer) return;
  proxyServer = createServer(async (req, res) => {
    // 红线 4：HTTP 请求回调，任何未捕获异常会杀死整个宿主 → 整体 try/catch
    try {
      await handleRequest(req, res);
    } catch (e) {
      try { log(`[portal-hub][proxy-request] ${String(e?.stack || e).slice(0, 300)}`); } catch {}
      try { sendJson(res, 500, { error: { message: "反代内部错误（已记录日志）", type: "internal_error" } }); } catch {}
    }
  });
  proxyServer.on("error", (e) => {
    const busy = e?.code === "EADDRINUSE";
    log(`反代启动失败: ${e?.message}${busy ? `（端口 ${PROXY_PORT} 被占用，1.5s 后重试；不抢占、不 kill 其他进程）` : ""}`);
    proxyError = e?.message;
    proxyServer = null;
    // 插件热重载时新旧宿主会短暂抢端口：重试而不是放弃（最多 10 次 ≈ 15s）
    if (busy && attempt < 10) setTimeout(() => startProxy(attempt + 1), 1500);
  });

  proxyServer.listen(PROXY_PORT, "127.0.0.1", () => {
    proxyError = null;
    log(`反代已启动: http://127.0.0.1:${PROXY_PORT} → 网关 ${GATEWAY_PORT}`);
  });
}

async function handleRequest(req, res) {
  {
    const startedAt = Date.now();
    const url = new URL(req.url, `http://127.0.0.1:${PROXY_PORT}`);
    const ua = req.headers["user-agent"] || "";
    const ip = req.socket?.remoteAddress || "";

    // 健康检查端点（反代自身存活，无需鉴权）
    if (url.pathname === "/portal-hub/health") {
      sendJson(res, 200, { ok: true, ts: new Date().toISOString() });
      return;
    }

    // ① 校验 portal-hub key
    const provided = extractKey(req, url);
    const keyInfo = validateKey(provided);
    if (!keyInfo) {
      recordCall({ keyId: null, keyName: "(无效key)", model: "", status: 401, ms: Date.now() - startedAt, userAgent: ua, ip, path: url.pathname });
      sendJson(res, 401, { error: { message: "无效或缺失的 Portal Hub 密钥。请在插件面板获取固定密钥。", type: "invalid_api_key" } });
      return;
    }

    // 缓冲请求体（为了读 model 做白名单校验；转发时再发出去）
    const bodyBuf = await readBody(req);
    const model = parseModel(bodyBuf);

    // ② 校验模型白名单（只对"选模型"的推理端点生效）
    //    /v1/models、/v1/responses 列表等元端点无 model 字段 → 放行；
    //    仅当请求体里真的带了 model 时才校验白名单。
    const MODEL_ENFORCING_PATH = /\/(chat\/completions|completions|messages|embeddings)$/;
    const needsModelCheck = MODEL_ENFORCING_PATH.test(url.pathname);
    if (needsModelCheck && model && !isModelAllowed(model)) {
      recordCall({ keyId: keyInfo.id, keyName: keyInfo.name, model, status: 403, ms: Date.now() - startedAt, userAgent: ua, ip, path: url.pathname });
      sendJson(res, 403, { error: { message: `模型 ${model} 未在 Portal Hub 白名单中。请在插件面板勾选允许的模型。`, type: "model_not_allowed" } });
      return;
    }

    // ③ 裸转发到网关 3425
    //    去掉 portal-hub key 头，换成网关期望的形式（localhost 不强制，但保持干净）
    const fwdHeaders = { ...req.headers };
    delete fwdHeaders["host"];
    delete fwdHeaders["content-length"];
    delete fwdHeaders["transfer-encoding"]; // 我们会重新设 content-length，两者不可并存（否则上游 400）
    delete fwdHeaders["x-api-key"];
    delete fwdHeaders["x-goog-api-key"];
    delete fwdHeaders["authorization"];
    // Cloudflare/反代会注入真实客户端 IP 头；Magpie 看到这些头会把请求当成
    // 外部请求并额外要求网关 Key。Portal Hub 已完成鉴权，这里统一剥掉，
    // 让上游按本机回环处理（Portal Hub 自己的请求日志仍保留真实 ip）。
    for (const h of ["x-forwarded-for", "x-real-ip", "cf-connecting-ip",
                     "true-client-ip", "x-client-ip", "forwarded",
                     "cf-pseudo-ipv4"]) {
      delete fwdHeaders[h];
    }
    fwdHeaders["host"] = `${GATEWAY_HOST}:${GATEWAY_PORT}`;
    if (bodyBuf.length) fwdHeaders["content-length"] = String(bodyBuf.length);

    const fwdReq = httpRequest(
      { host: GATEWAY_HOST, port: GATEWAY_PORT, method: req.method, path: url.pathname + url.search, headers: fwdHeaders },
      (fwdRes) => {
        // ④ 流式 pipe 回客户端（SSE 不能缓冲）
        res.writeHead(fwdRes.statusCode || 502, fwdRes.headers);
        fwdRes.pipe(res);

        // 记录（流式没有总 token，记录状态+耗时；tokens 从 body 抽，见下）
        fwdRes.on("end", () => {
          recordCall({
            keyId: keyInfo.id, keyName: keyInfo.name, model,
            status: fwdRes.statusCode || 0, ms: Date.now() - startedAt,
            userAgent: ua, ip, path: url.pathname,
          });
        });
      }
    );

    fwdReq.on("error", (e) => {
      log(`转发网关失败: ${e?.message}`);
      recordCall({ keyId: keyInfo.id, keyName: keyInfo.name, model, status: 502, ms: Date.now() - startedAt, userAgent: ua, ip, path: url.pathname });
      sendJson(res, 502, { error: { message: `转发到 Magpie 网关失败: ${e?.message}`, type: "bad_gateway" } });
    });

    if (bodyBuf.length) fwdReq.write(bodyBuf);
    fwdReq.end();
  }
}

export function stopProxy() {
  if (proxyServer) {
    try { proxyServer.close(); } catch {}
    proxyServer = null;
    log("反代已停止");
  }
}
