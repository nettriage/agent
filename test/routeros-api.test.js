import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";
import {
  computeLegacyChallengeResponse,
  decodeWordLength,
  encodeSentence,
  encodeWordLength,
  SentenceParser,
} from "../src/routeros-api.js";
import {
  analyzeMikroTikSnapshot,
  fetchMikroTikSnapshot,
  parseMikroTikTarget,
  runMikroTikPing,
} from "../src/mikrotik.js";

function startMockRouterOsServer({
  user = "nettriage",
  pass = "secret123",
  legacyAuth = false,
  trapCommands = new Set(),
  chunkByteByByte = false,
} = {}) {
  const challengeHex = "0123456789abcdef0123456789abcdef";

  const sendSentences = (socket, sentences) => {
    const payload = Buffer.concat(sentences.map((s) => encodeSentence(s)));
    if (!chunkByteByByte) {
      socket.write(payload);
      return;
    }
    for (let i = 0; i < payload.length; i += 1) {
      socket.write(payload.subarray(i, i + 1));
    }
  };

  const server = net.createServer((socket) => {
    const parser = new SentenceParser();
    let authed = false;

    socket.on("data", (chunk) => {
      const sentences = parser.push(chunk);
      for (const sentence of sentences) {
        const cmd = sentence.type;
        const attrs = sentence.attributes;

        if (cmd === "/login") {
          if (legacyAuth && !attrs.response) {
            sendSentences(socket, [["!done", `=ret=${challengeHex}`]]);
            continue;
          }

          if (legacyAuth) {
            const expected = computeLegacyChallengeResponse(pass, challengeHex);
            if (attrs.name === user && attrs.response === expected) {
              authed = true;
              sendSentences(socket, [["!done"]]);
            } else {
              sendSentences(socket, [
                ["!trap", "=message=cannot log in"],
                ["!done"],
              ]);
            }
            continue;
          }

          if (attrs.name === user && attrs.password === pass) {
            authed = true;
            sendSentences(socket, [["!done"]]);
          } else {
            sendSentences(socket, [
              ["!trap", "=message=invalid user name or password"],
              ["!done"],
            ]);
          }
          continue;
        }

        if (!authed) {
          sendSentences(socket, [
            ["!trap", "=message=not logged in"],
            ["!done"],
          ]);
          continue;
        }

        if (trapCommands.has(cmd)) {
          sendSentences(socket, [
            ["!trap", "=message=not enough permissions"],
            ["!done"],
          ]);
          continue;
        }

        if (cmd === "/ip/dhcp-server/lease/print") {
          sendSentences(socket, [
            [
              "!re",
              "=address=10.50.0.42",
              "=mac-address=AA:BB:CC:DD:EE:FF",
              "=status=bound",
              "=last-seen=12s",
              "=expires-after=9m48s",
            ],
            ["!done"],
          ]);
        } else if (cmd === "/ip/arp/print") {
          // RouterOS v6 style ARP entries (complete=true/false, no status field)
          sendSentences(socket, [
            [
              "!re",
              "=address=10.50.0.42",
              "=mac-address=AA:BB:CC:DD:EE:FF",
              "=interface=ether2",
              "=complete=false",
            ],
            [
              "!re",
              "=address=10.50.0.42",
              "=mac-address=AA:BB:CC:DD:EE:FF",
              "=interface=ether2",
              "=complete=true",
            ],
            ["!done"],
          ]);
        } else if (cmd === "/ppp/active/print") {
          sendSentences(socket, [
            [
              "!re",
              "=name=ivan_petrov",
              "=caller-id=AA:BB:CC:DD:EE:FF",
              "=address=10.50.0.42",
              "=uptime=2h15m",
              "=service=pppoe",
            ],
            ["!done"],
          ]);
        } else if (cmd === "/log/print") {
          sendSentences(socket, [
            [
              "!re",
              "=time=12:00:01",
              "=topics=dhcp,info",
              "=message=dhcp1 assigned 10.50.0.42 to AA:BB:CC:DD:EE:FF",
            ],
            ["!done"],
          ]);
        } else if (cmd === "/ping") {
          sendSentences(socket, [
            [
              "!re",
              "=seq=0",
              `=host=${attrs.address}`,
              "=time=2ms",
              "=sent=1",
              "=received=1",
              "=packet-loss=0",
              "=avg-rtt=2ms",
            ],
            [
              "!re",
              "=seq=1",
              `=host=${attrs.address}`,
              "=time=3ms",
              "=sent=2",
              "=received=2",
              "=packet-loss=0",
              "=avg-rtt=2ms",
            ],
            [
              "!re",
              "=seq=2",
              `=host=${attrs.address}`,
              "=time=2ms",
              "=sent=3",
              "=received=3",
              "=packet-loss=0",
              "=avg-rtt=2ms",
            ],
            ["!done"],
          ]);
        } else {
          sendSentences(socket, [
            ["!trap", `=message=unknown command ${cmd}`],
            ["!done"],
          ]);
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        port,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test("encodeWordLength / decodeWordLength round-trips across all length classes", () => {
  const lengths = [0, 1, 127, 128, 16383, 16384, 2097151, 2097152];
  for (const len of lengths) {
    const encoded = encodeWordLength(len);
    const decoded = decodeWordLength(encoded, 0);
    assert.deepEqual(decoded, { length: len, bytesRead: encoded.length });
  }
});

test("SentenceParser handles byte-by-byte fragmented TCP chunks", () => {
  const raw = Buffer.concat([
    encodeSentence(["!re", "=address=10.0.0.1", "=status=bound"]),
    encodeSentence(["!done"]),
  ]);
  const parser = new SentenceParser();
  const collected = [];

  for (let i = 0; i < raw.length; i += 1) {
    collected.push(...parser.push(raw.subarray(i, i + 1)));
  }

  assert.equal(collected.length, 2);
  assert.deepEqual(collected[0], {
    type: "!re",
    attributes: { address: "10.0.0.1", status: "bound" },
  });
  assert.deepEqual(collected[1], { type: "!done", attributes: {} });
});

test("parseMikroTikTarget detects REST, api, and api-ssl schemes and ports", () => {
  assert.deepEqual(
    parseMikroTikTarget({ MIKROTIK_BASE_URL: "https://10.0.0.1/" }),
    { protocol: "rest", baseUrl: "https://10.0.0.1" }
  );

  assert.deepEqual(
    parseMikroTikTarget({ MIKROTIK_BASE_URL: "api://10.0.0.2" }),
    {
      protocol: "api",
      host: "10.0.0.2",
      port: 8728,
      useTls: false,
      tlsInsecure: false,
    }
  );

  assert.deepEqual(
    parseMikroTikTarget({
      MIKROTIK_BASE_URL: "apis://10.0.0.3:9729",
      MIKROTIK_TLS_INSECURE: true,
    }),
    {
      protocol: "api-ssl",
      host: "10.0.0.3",
      port: 9729,
      useTls: true,
      tlsInsecure: true,
    }
  );

  assert.deepEqual(
    parseMikroTikTarget({
      MIKROTIK_BASE_URL: "10.0.0.4",
      MIKROTIK_PROTOCOL: "api",
    }),
    {
      protocol: "api",
      host: "10.0.0.4",
      port: 8728,
      useTls: false,
      tlsInsecure: false,
    }
  );
});

test("Binary API works end-to-end with modern login (>= 6.43 / v7) and v6 ARP format", async () => {
  const srv = await startMockRouterOsServer({ chunkByteByByte: true });
  try {
    const env = {
      MIKROTIK_BASE_URL: `api://127.0.0.1:${srv.port}`,
      MIKROTIK_USER: "nettriage",
      MIKROTIK_PASS: "secret123",
    };

    const snapshot = await fetchMikroTikSnapshot(env);
    assert.equal(snapshot.status, "ok");

    const analysis = analyzeMikroTikSnapshot(snapshot, {
      macs: ["AA:BB:CC:DD:EE:FF"],
    });
    assert.equal(analysis.status, "ok");
    assert.equal(analysis.dhcp.status, "bound");
    assert.equal(analysis.dhcp.ip, "10.50.0.42");
    assert.equal(analysis.arp.status, "reachable");
    assert.equal(analysis.ppp.name, "ivan_petrov");
    assert.equal(analysis.logs.length, 1);
    assert.equal(analysis.hasBoundDhcpAndReachableArp, true);

    const ping = await runMikroTikPing(env, "10.50.0.42");
    assert.deepEqual(ping, {
      status: "ok",
      ip: "10.50.0.42",
      sent: 3,
      received: 3,
      lossPct: 0,
      avgRtt: "2ms",
    });
  } finally {
    await srv.close();
  }
});

test("Binary API supports legacy RouterOS (< 6.43) MD5 challenge-response login", async () => {
  const srv = await startMockRouterOsServer({ legacyAuth: true });
  try {
    const env = {
      MIKROTIK_BASE_URL: `api://127.0.0.1:${srv.port}`,
      MIKROTIK_USER: "nettriage",
      MIKROTIK_PASS: "secret123",
    };

    const snapshot = await fetchMikroTikSnapshot(env);
    assert.equal(snapshot.status, "ok");
    assert.equal(snapshot.results.dhcp.ok, true);
    assert.equal(snapshot.results.arp.ok, true);
  } finally {
    await srv.close();
  }
});

test("Binary API handles partial !trap without failing the entire snapshot", async () => {
  const srv = await startMockRouterOsServer({
    trapCommands: new Set(["/ppp/active/print"]),
  });
  try {
    const env = {
      MIKROTIK_BASE_URL: `api://127.0.0.1:${srv.port}`,
      MIKROTIK_USER: "nettriage",
      MIKROTIK_PASS: "secret123",
    };

    const snapshot = await fetchMikroTikSnapshot(env);
    assert.equal(snapshot.status, "ok");
    assert.equal(snapshot.results.dhcp.ok, true);
    assert.equal(snapshot.results.arp.ok, true);
    assert.equal(snapshot.results.ppp.ok, false);
    assert.match(snapshot.results.ppp.error, /not enough permissions/);
    assert.equal(snapshot.results.log.ok, true);
  } finally {
    await srv.close();
  }
});

test("Binary API returns unreachable on invalid credentials", async () => {
  const srv = await startMockRouterOsServer();
  try {
    const env = {
      MIKROTIK_BASE_URL: `api://127.0.0.1:${srv.port}`,
      MIKROTIK_USER: "nettriage",
      MIKROTIK_PASS: "wrongpass",
    };

    const snapshot = await fetchMikroTikSnapshot(env);
    assert.equal(snapshot.status, "unreachable");
    assert.match(snapshot.error, /invalid user name or password/);
  } finally {
    await srv.close();
  }
});
