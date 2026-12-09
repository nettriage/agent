const DEFAULT_TIMEOUT_MS = 4500;
const PING_TIMEOUT_MS = 5000;

export function isValidIpv4(value) {
  const ip = String(value ?? "").trim();
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    return false;
  }
  return ip.split(".").every((octet) => {
    const num = Number(octet);
    return num >= 0 && num <= 255;
  });
}

export function normalizeMac(value) {
  const cleaned = String(value ?? "").trim();
  if (!cleaned) {
    return "";
  }
  const hexOnly = cleaned.replace(/[:\-.\s]/g, "");
  if (/^[0-9a-fA-F]{12}$/.test(hexOnly)) {
    return hexOnly.toUpperCase().match(/.{2}/g).join(":");
  }
  return cleaned.toUpperCase();
}

function stripMacSeparators(mac) {
  return String(mac ?? "")
    .replace(/[:\-.\s]/g, "")
    .toUpperCase();
}

function parseJsonSafe(text) {
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function fetchRestEndpoint(baseUrl, path, authHeader, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const url = `${baseUrl}${path}`;

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: authHeader,
      },
      signal: controller.signal,
    });
    const rawText = await response.text();
    const data = parseJsonSafe(rawText);

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        data: null,
        error: `HTTP ${response.status}${data?.detail ? `: ${data.detail}` : data?.message ? `: ${data.message}` : ""}`,
      };
    }

    return {
      ok: true,
      status: response.status,
      data: Array.isArray(data) ? data : [],
      error: null,
    };
  } catch (err) {
    const isAbort = err?.name === "AbortError";
    return {
      ok: false,
      status: 0,
      data: null,
      error: isAbort
        ? `Request timed out after ${timeoutMs}ms`
        : err instanceof Error
          ? err.message
          : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchMikroTikSnapshot(env, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const baseUrl = String(env.MIKROTIK_BASE_URL ?? "")
    .trim()
    .replace(/\/+$/, "");

  if (!baseUrl) {
    return null;
  }

  const user = String(env.MIKROTIK_USER ?? "");
  const pass = String(env.MIKROTIK_PASS ?? "");
  const authHeader = `Basic ${btoa(`${user}:${pass}`)}`;

  const endpoints = [
    ["dhcp", "/rest/ip/dhcp-server/lease"],
    ["arp", "/rest/ip/arp"],
    ["ppp", "/rest/ppp/active"],
    ["log", "/rest/log"],
  ];

  const settled = await Promise.allSettled(
    endpoints.map(([, path]) =>
      fetchRestEndpoint(baseUrl, path, authHeader, timeoutMs)
    )
  );

  const results = {};
  let successCount = 0;
  let firstError = null;

  endpoints.forEach(([key], index) => {
    const item = settled[index];
    if (item.status === "fulfilled") {
      results[key] = item.value;
      if (item.value.ok) {
        successCount += 1;
      } else if (!firstError) {
        firstError = item.value.error;
      }
    } else {
      const errMsg =
        item.reason instanceof Error
          ? item.reason.message
          : String(item.reason);
      results[key] = { ok: false, status: 0, data: null, error: errMsg };
      if (!firstError) {
        firstError = errMsg;
      }
    }
  });

  if (successCount === 0) {
    return {
      status: "unreachable",
      error: firstError || "All MikroTik REST endpoints failed",
      results,
    };
  }

  return {
    status: "ok",
    error: null,
    results,
  };
}

export function analyzeMikroTikSnapshot(
  snapshot,
  { macs = [], ips = [], logins = [] } = {}
) {
  if (!snapshot) {
    return null;
  }

  if (snapshot.status !== "ok") {
    return {
      status: "unreachable",
      error: snapshot.error || "MikroTik router unreachable",
      dhcp: null,
      arp: null,
      ppp: null,
      logs: [],
      hasBoundDhcpAndReachableArp: false,
    };
  }

  const macSet = new Set(
    macs.map((m) => normalizeMac(m)).filter(Boolean)
  );
  const rawMacTokens = new Set(
    Array.from(macSet)
      .map((m) => stripMacSeparators(m))
      .filter((m) => m.length === 12)
  );
  const ipSet = new Set(
    ips.map((ip) => String(ip ?? "").trim()).filter(Boolean)
  );
  const loginSet = new Set(
    logins.map((l) => String(l ?? "").trim().toLowerCase()).filter(Boolean)
  );

  const { dhcp: dhcpRes, arp: arpRes, ppp: pppRes, log: logRes } =
    snapshot.results;

  // 1. DHCP Lease
  let dhcpMatch = null;
  if (dhcpRes?.ok && Array.isArray(dhcpRes.data)) {
    const matches = dhcpRes.data.filter((entry) => {
      const entryMac = normalizeMac(entry["mac-address"]);
      const activeMac = normalizeMac(entry["active-mac-address"]);
      const addr = String(entry.address ?? "").trim();
      const activeAddr = String(entry["active-address"] ?? "").trim();
      return (
        (entryMac && macSet.has(entryMac)) ||
        (activeMac && macSet.has(activeMac)) ||
        (addr && ipSet.has(addr)) ||
        (activeAddr && ipSet.has(activeAddr))
      );
    });
    // Prefer "bound" lease if multiple entries exist
    const chosen =
      matches.find((m) => String(m.status ?? "").toLowerCase() === "bound") ||
      matches[0] ||
      null;

    if (chosen) {
      const leaseIp =
        String(chosen["active-address"] || chosen.address || "").trim();
      if (leaseIp) {
        ipSet.add(leaseIp);
      }
      const leaseMac = normalizeMac(
        chosen["active-mac-address"] || chosen["mac-address"]
      );
      if (leaseMac) {
        macSet.add(leaseMac);
        const stripped = stripMacSeparators(leaseMac);
        if (stripped.length === 12) {
          rawMacTokens.add(stripped);
        }
      }
      dhcpMatch = {
        status: String(chosen.status || "unknown"),
        ip: leaseIp || "—",
        mac: leaseMac || "—",
        lastSeen: chosen["last-seen"] || null,
        expiresAfter: chosen["expires-after"] || null,
      };
    }
  }

  // 2. ARP
  let arpMatch = null;
  if (arpRes?.ok && Array.isArray(arpRes.data)) {
    const matches = arpRes.data.filter((entry) => {
      const entryMac = normalizeMac(entry["mac-address"]);
      const addr = String(entry.address ?? "").trim();
      return (
        (entryMac && macSet.has(entryMac)) ||
        (addr && ipSet.has(addr))
      );
    });
    const chosen =
      matches.find(
        (m) => String(m.status ?? "").toLowerCase() === "reachable"
      ) ||
      matches[0] ||
      null;

    if (chosen) {
      const status =
        chosen.status ||
        (chosen.complete === "true" || chosen.complete === true
          ? "reachable"
          : "incomplete");
      arpMatch = {
        status: String(status),
        interface: chosen.interface || "—",
        ip: chosen.address || "—",
        mac: normalizeMac(chosen["mac-address"]) || "—",
      };
    }
  }

  // 3. PPPoE Active
  let pppMatch = null;
  if (pppRes?.ok && Array.isArray(pppRes.data)) {
    const chosen =
      pppRes.data.find((entry) => {
        const name = String(entry.name ?? "").trim().toLowerCase();
        const callerMac = normalizeMac(entry["caller-id"]);
        const addr = String(entry.address ?? "").trim();
        return (
          (name && loginSet.has(name)) ||
          (callerMac && macSet.has(callerMac)) ||
          (addr && ipSet.has(addr))
        );
      }) || null;

    if (chosen) {
      pppMatch = {
        status: "active",
        name: chosen.name || "—",
        ip: chosen.address || "—",
        uptime: chosen.uptime || "—",
        service: chosen.service || "pppoe",
      };
    }
  }

  // 4. Recent Logs (last 3 relevant lines)
  let recentLogs = [];
  if (logRes?.ok && Array.isArray(logRes.data)) {
    const searchTokens = [];
    for (const mac of macSet) {
      searchTokens.push(mac.toLowerCase());
    }
    for (const rawMac of rawMacTokens) {
      searchTokens.push(rawMac.toLowerCase());
    }
    for (const login of loginSet) {
      if (login.length >= 3) {
        searchTokens.push(login);
      }
    }
    for (const ip of ipSet) {
      searchTokens.push(ip.toLowerCase());
    }

    if (searchTokens.length > 0) {
      const matchingLogs = logRes.data.filter((entry) => {
        const msg = String(entry.message ?? "").toLowerCase();
        if (!msg) {
          return false;
        }
        return searchTokens.some((token) => msg.includes(token));
      });
      recentLogs = matchingLogs.slice(-3).map((entry) => ({
        time: entry.time || "",
        topics: entry.topics || "",
        message: String(entry.message || "").slice(0, 180),
      }));
    }
  }

  const isDhcpBound =
    dhcpMatch !== null && dhcpMatch.status.toLowerCase() === "bound";
  const isArpReachable =
    arpMatch !== null && arpMatch.status.toLowerCase() === "reachable";

  return {
    status: "ok",
    error: null,
    dhcp: dhcpRes?.ok ? dhcpMatch : { error: dhcpRes?.error || "error" },
    arp: arpRes?.ok ? arpMatch : { error: arpRes?.error || "error" },
    ppp: pppRes?.ok ? pppMatch : { error: pppRes?.error || "error" },
    logs: logRes?.ok ? recentLogs : null,
    logsError: logRes?.ok ? null : logRes?.error || "error",
    hasBoundDhcpAndReachableArp: isDhcpBound && isArpReachable,
    ping: null,
  };
}

export function selectMikroTikTargetIp(mikrotik, serviceIps = []) {
  const candidates = [
    mikrotik?.ppp?.ip,
    mikrotik?.dhcp?.ip,
    mikrotik?.arp?.ip,
    ...serviceIps,
  ];

  for (const candidate of candidates) {
    const trimmed = String(candidate ?? "").trim();
    if (isValidIpv4(trimmed)) {
      return trimmed;
    }
  }

  return null;
}

export async function runMikroTikPing(
  env,
  targetIp,
  { count = "3", timeoutMs = PING_TIMEOUT_MS } = {}
) {
  const baseUrl = String(env.MIKROTIK_BASE_URL ?? "")
    .trim()
    .replace(/\/+$/, "");

  if (!baseUrl) {
    return null;
  }

  if (!isValidIpv4(targetIp)) {
    return {
      status: "skipped",
      ip: null,
      reason: "no IP",
    };
  }

  const user = String(env.MIKROTIK_USER ?? "");
  const pass = String(env.MIKROTIK_PASS ?? "");
  const authHeader = `Basic ${btoa(`${user}:${pass}`)}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${baseUrl}/rest/ping`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: authHeader,
      },
      body: JSON.stringify({
        address: targetIp,
        count: String(count),
      }),
      signal: controller.signal,
    });

    const rawText = await response.text();
    const data = parseJsonSafe(rawText);

    if (!response.ok) {
      return {
        status: "unavailable",
        ip: targetIp,
        error: `HTTP ${response.status}${data?.detail ? `: ${data.detail}` : data?.message ? `: ${data.message}` : ""}`,
      };
    }

    if (!Array.isArray(data) || data.length === 0) {
      return {
        status: "unavailable",
        ip: targetIp,
        error: "Unexpected empty ping response",
      };
    }

    const last = data[data.length - 1] || {};
    const parsedSent = Number(last.sent);
    const sent =
      Number.isFinite(parsedSent) && parsedSent > 0 ? parsedSent : data.length;

    const parsedReceived = Number(last.received);
    const received = Number.isFinite(parsedReceived)
      ? parsedReceived
      : data.filter(
          (item) =>
            String(item?.status ?? "").toLowerCase() !== "timeout" &&
            (Boolean(item?.time) || Number(item?.received) > 0)
        ).length;

    const parsedLoss = Number(last["packet-loss"]);
    const lossPct = Number.isFinite(parsedLoss)
      ? parsedLoss
      : sent > 0
        ? Math.round(((sent - received) / sent) * 100)
        : 100;

    const avgRtt = last["avg-rtt"] || (received > 0 ? last.time || null : null);

    return {
      status: "ok",
      ip: targetIp,
      sent,
      received,
      lossPct,
      avgRtt,
    };
  } catch (err) {
    const isAbort = err?.name === "AbortError";
    return {
      status: "unavailable",
      ip: targetIp,
      error: isAbort
        ? `Request timed out after ${timeoutMs}ms`
        : err instanceof Error
          ? err.message
          : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}
