import fs from "node:fs";
import path from "node:path";
import WebSocket from "ws";
import {
  analyzeMikroTikSnapshot,
  fetchMikroTikSnapshot,
  parseMikroTikTarget,
  runMikroTikPing,
  selectMikroTikTargetIp,
} from "./src/mikrotik.js";

const AGENT_WS_URL = (
  process.env.AGENT_WS_URL || "wss://hook.nettriage.net/agent/connect"
).trim();
const AGENT_TOKEN = (process.env.AGENT_TOKEN || "").trim();
const ROUTERS_CONFIG_PATH = (
  process.env.ROUTERS_CONFIG_PATH || "./routers.json"
).trim();

const RECONNECT_DELAY_MS = Number(process.env.RECONNECT_DELAY_MS) || 4000;
const HEARTBEAT_INTERVAL_MS = Number(process.env.HEARTBEAT_INTERVAL_MS) || 30000;
const ROUTER_BATCH_SIZE = 5;

if (!AGENT_TOKEN) {
  console.error("[agent] Missing required AGENT_TOKEN environment variable.");
  process.exit(1);
}

function loadRoutersConfig(configPath) {
  const resolvedPath = path.resolve(configPath);
  let raw;
  try {
    raw = fs.readFileSync(resolvedPath, "utf8");
  } catch (err) {
    console.error(
      `[agent] Failed to read routers config at ${resolvedPath}: ${err.message}`
    );
    process.exit(1);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    console.error(
      `[agent] Invalid JSON in routers config ${resolvedPath}: ${err.message}`
    );
    process.exit(1);
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    console.error(
      `[agent] Routers config ${resolvedPath} must be a non-empty JSON array.`
    );
    process.exit(1);
  }

  const routers = [];
  const seenIds = new Set();

  for (let i = 0; i < parsed.length; i += 1) {
    const entry = parsed[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      console.error(
        `[agent] Invalid router entry at index ${i}: expected an object.`
      );
      process.exit(1);
    }

    const id =
      entry.id !== undefined && entry.id !== null
        ? String(entry.id).trim()
        : "";
    const name = typeof entry.name === "string" ? entry.name.trim() : "";
    const rawProtocol =
      typeof entry.protocol === "string"
        ? entry.protocol.trim().toLowerCase()
        : "";
    const protocol = rawProtocol === "apis" ? "api-ssl" : rawProtocol;

    let baseUrl =
      typeof entry.baseUrl === "string"
        ? entry.baseUrl.trim().replace(/\/+$/, "")
        : "";

    if (!baseUrl && typeof entry.host === "string" && entry.host.trim()) {
      const host = entry.host.trim();
      const port =
        entry.port !== undefined && entry.port !== null && String(entry.port).trim()
          ? `:${String(entry.port).trim()}`
          : "";
      baseUrl = `${host}${port}`;
    }

    const user = typeof entry.user === "string" ? entry.user.trim() : "";
    const pass = typeof entry.pass === "string" ? entry.pass : "";
    const tlsInsecure = Boolean(entry.tlsInsecure);

    const missing = [];
    if (!id) missing.push("id");
    if (!name) missing.push("name");
    if (!baseUrl) missing.push("baseUrl (or host)");
    if (!user) missing.push("user");
    if (!pass) missing.push("pass");

    if (missing.length > 0) {
      console.error(
        `[agent] Invalid router entry at index ${i}: missing required field(s): ${missing.join(", ")}.`
      );
      process.exit(1);
    }

    if (protocol && !["rest", "api", "api-ssl"].includes(protocol)) {
      console.error(
        `[agent] Invalid router entry at index ${i}: unsupported protocol "${entry.protocol}". Expected "rest", "api", or "api-ssl".`
      );
      process.exit(1);
    }

    const parsedTarget = parseMikroTikTarget({
      MIKROTIK_BASE_URL: baseUrl,
      MIKROTIK_PROTOCOL: protocol,
      MIKROTIK_TLS_INSECURE: tlsInsecure,
    });
    if (!parsedTarget) {
      console.error(
        `[agent] Invalid router entry at index ${i}: unable to parse baseUrl "${baseUrl}".`
      );
      process.exit(1);
    }

    if (seenIds.has(id)) {
      console.error(
        `[agent] Duplicate router id "${id}" in routers config ${resolvedPath}.`
      );
      process.exit(1);
    }
    seenIds.add(id);

    routers.push({
      id,
      name,
      baseUrl,
      protocol: parsedTarget.protocol,
      tlsInsecure,
      user,
      pass,
    });
  }

  return routers;
}

const ROUTERS = loadRoutersConfig(ROUTERS_CONFIG_PATH);
const ROUTERS_BY_ID = new Map(ROUTERS.map((r) => [r.id, r]));

console.log(
  `[agent] Loaded ${ROUTERS.length} router(s) from ${path.resolve(ROUTERS_CONFIG_PATH)}: ${ROUTERS.map((r) => `${r.name} (id=${r.id}, protocol=${r.protocol})`).join(", ")}`
);

function toArray(list, single) {
  if (Array.isArray(list) && list.length > 0) {
    return list.filter(Boolean);
  }
  return single ? [single] : [];
}

function routerToEnv(router) {
  return {
    MIKROTIK_BASE_URL: router.baseUrl,
    MIKROTIK_PROTOCOL: router.protocol,
    MIKROTIK_TLS_INSECURE: router.tlsInsecure,
    MIKROTIK_USER: router.user,
    MIKROTIK_PASS: router.pass,
  };
}

function hasSubscriberMatch(result) {
  if (!result || result.status !== "ok") {
    return false;
  }
  const hasDhcp = Boolean(result.dhcp) && !result.dhcp.error;
  const hasArp = Boolean(result.arp) && !result.arp.error;
  const hasPpp = Boolean(result.ppp) && !result.ppp.error;
  const hasPing =
    result.ping?.status === "ok" && Number(result.ping.received) > 0;
  return hasDhcp || hasArp || hasPpp || hasPing;
}

async function diagnoseRouter(router, { macs, ips, logins, serviceIps }, { runPingAlways = false } = {}) {
  const mikrotikEnv = routerToEnv(router);
  const snapshot = await fetchMikroTikSnapshot(mikrotikEnv);
  const result = analyzeMikroTikSnapshot(snapshot, { macs, ips, logins });

  if (result?.status === "ok") {
    const hasTableMatch = hasSubscriberMatch(result);
    const targetIp = selectMikroTikTargetIp(result, serviceIps);

    if (runPingAlways || hasTableMatch || targetIp) {
      if (targetIp) {
        result.ping = await runMikroTikPing(mikrotikEnv, targetIp);
      } else {
        result.ping = { status: "skipped", ip: null, reason: "no IP" };
      }
    }
  }

  return {
    ...result,
    routerId: router.id,
    routerName: router.name,
  };
}

async function runDiagnosis(payload = {}) {
  const macs = toArray(payload.macs, payload.mac);
  const ips = toArray(payload.ips, payload.ip);
  const logins = toArray(payload.logins, payload.login);
  const serviceIps = toArray(payload.serviceIps, payload.ip);
  const requestedRouterId =
    payload.routerId !== undefined && payload.routerId !== null
      ? String(payload.routerId).trim()
      : "";

  const targetRouter = requestedRouterId
    ? ROUTERS_BY_ID.get(requestedRouterId)
    : null;

  // 1. Targeted lookup when routerId matches a configured router
  if (targetRouter) {
    console.log(
      `[agent] Targeted diagnosis on router ${targetRouter.name} (id=${targetRouter.id})`
    );
    return diagnoseRouter(
      targetRouter,
      { macs, ips, logins, serviceIps },
      { runPingAlways: true }
    );
  }

  // 2. Broadcast across all configured routers in batches of up to 5
  if (requestedRouterId) {
    console.log(
      `[agent] Requested routerId=${requestedRouterId} not in routers.json; broadcasting across ${ROUTERS.length} router(s).`
    );
  } else {
    console.log(
      `[agent] No routerId provided; broadcasting across ${ROUTERS.length} router(s).`
    );
  }

  const checkedRouters = [];
  let anyReachable = false;
  let firstUnreachableError = null;

  for (let i = 0; i < ROUTERS.length; i += ROUTER_BATCH_SIZE) {
    const batch = ROUTERS.slice(i, i + ROUTER_BATCH_SIZE);
    const settled = await Promise.allSettled(
      batch.map((router) =>
        diagnoseRouter(
          router,
          { macs, ips, logins, serviceIps },
          { runPingAlways: false }
        )
      )
    );

    for (let j = 0; j < batch.length; j += 1) {
      const router = batch[j];
      checkedRouters.push(router.name);
      const item = settled[j];

      if (item.status === "fulfilled") {
        const res = item.value;
        if (res.status === "ok") {
          anyReachable = true;
          if (hasSubscriberMatch(res)) {
            return res;
          }
        } else if (!firstUnreachableError) {
          firstUnreachableError = res.error || "Router unreachable";
        }
      } else if (!firstUnreachableError) {
        firstUnreachableError =
          item.reason instanceof Error
            ? item.reason.message
            : String(item.reason);
      }
    }
  }

  if (!anyReachable) {
    return {
      status: "unreachable",
      error: firstUnreachableError || "All configured routers are unreachable",
      checkedRouters,
    };
  }

  return {
    status: "not_found",
    checkedRouters,
  };
}

let socket = null;
let heartbeatTimer = null;
let reconnectTimer = null;
let shuttingDown = false;

function clearTimers() {
  if (heartbeatTimer) {
    clearInterval(heartbeatTimer);
    heartbeatTimer = null;
  }
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

function scheduleReconnect() {
  if (shuttingDown || reconnectTimer) {
    return;
  }
  console.log(`[agent] Reconnecting in ${RECONNECT_DELAY_MS}ms...`);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connect();
  }, RECONNECT_DELAY_MS);
}

function connect() {
  if (shuttingDown) {
    return;
  }

  console.log(`[agent] Connecting to ${AGENT_WS_URL}...`);
  const ws = new WebSocket(AGENT_WS_URL, {
    headers: {
      Authorization: `Bearer ${AGENT_TOKEN}`,
    },
  });
  socket = ws;

  let isAlive = true;

  ws.on("open", () => {
    isAlive = true;
    console.log("[agent] Connected to AgentHub.");

    heartbeatTimer = setInterval(() => {
      if (!isAlive) {
        console.warn("[agent] Heartbeat timeout; terminating socket.");
        ws.terminate();
        return;
      }
      isAlive = false;
      try {
        ws.ping();
      } catch {
        ws.terminate();
      }
    }, HEARTBEAT_INTERVAL_MS);
  });

  ws.on("pong", () => {
    isAlive = true;
  });

  ws.on("message", async (rawData) => {
    let msg = null;
    try {
      msg = JSON.parse(rawData.toString("utf8"));
    } catch {
      return;
    }

    if (msg?.type === "pong") {
      isAlive = true;
      return;
    }

    if (msg?.type === "diagnose" && msg.requestId) {
      const { requestId, payload } = msg;
      console.log(
        `[agent] Running diagnosis requestId=${requestId} routerId=${payload?.routerId || "-"} mac=${payload?.mac || "-"} ip=${payload?.ip || "-"} login=${payload?.login || "-"}`
      );

      let data;
      try {
        data = await runDiagnosis(payload);
      } catch (err) {
        data = {
          status: "unreachable",
          error: err instanceof Error ? err.message : String(err),
        };
      }

      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: "diagnose_result",
            requestId,
            data,
          })
        );
        console.log(
          `[agent] Sent diagnose_result requestId=${requestId} status=${data?.status || "unknown"} router=${data?.routerName || "-"}`
        );
      }
    }
  });

  ws.on("close", (code, reasonBuffer) => {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    const reason = reasonBuffer ? reasonBuffer.toString("utf8") : "";
    console.log(
      `[agent] Disconnected (code=${code}${reason ? `, reason=${reason}` : ""}).`
    );
    scheduleReconnect();
  });

  ws.on("error", (err) => {
    console.error(`[agent] WebSocket error: ${err.message}`);
  });
}

function shutdown(signal) {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;
  console.log(`[agent] Received ${signal}, shutting down...`);
  clearTimers();
  if (socket && socket.readyState === WebSocket.OPEN) {
    socket.close(1000, "Agent shutdown");
  }
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

connect();
