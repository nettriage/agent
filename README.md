# NetTriage Agent

Self-hosted, lightweight Docker agent for [NetTriage](https://nettriage.net) that runs inside your ISP management network and collects live subscriber diagnostics from MikroTik RouterOS v7 routers.

## What the Agent Does

When NetTriage Cloud receives a support ticket event, it sends a targeted diagnostic request to the agent over an encrypted WebSocket tunnel. The agent queries the relevant MikroTik router via RouterOS v7 REST API:

- `GET /rest/ip/dhcp-server/lease` — DHCP lease state (`bound`, IP, MAC, `last-seen`, `expires-after`)
- `GET /rest/ip/arp` — ARP table status (`reachable` / `incomplete`, interface, IP, MAC)
- `GET /rest/ppp/active` — Active PPPoE session (username, IP, uptime)
- `GET /rest/log` — Recent log entries matching the subscriber
- `POST /rest/ping` — 3-packet ICMP reachability check to the subscriber's IP

The agent **never modifies** router configuration, queues, firewall rules, or interfaces.

## Security & Data Minimization

- **No inbound ports:** The agent initiates a single outbound TLS WebSocket connection (`wss://hook.nettriage.net/agent/connect`) authenticated with your `AGENT_TOKEN`. You do not need to open firewall ports, expose RouterOS APIs to the internet, or set up VPN peering.
- **Local filtering:** Full DHCP, ARP, PPPoE, and log tables are fetched locally from the router and filtered inside your network by the target subscriber's MAC, IP, or login. Only the matched subscriber's state (and up to 3 relevant log lines, truncated to 180 chars) is sent to NetTriage Cloud.
- **Local credentials:** Router IP addresses and API credentials remain exclusively in your local `routers.json` mounted read-only into the container and are never transmitted to NetTriage Cloud.

## Required RouterOS Permissions

Create a dedicated RouterOS v7 API user with minimal permissions — **`read`** (for DHCP/ARP/PPP/log queries), **`rest-api`** (or `api` / `web` depending on your RouterOS version), and **`test`** (required for `/rest/ping`):

```routeros
/user group add name=nettriage policy=read,test,rest-api
/user add name=nettriage group=nettriage password="STRONG_PASSWORD_HERE"
```

> Ensure the `www-ssl` (HTTPS) or `www` service is enabled on your management interface and restricted to the host running the agent.

## Quick Start (Docker Compose)

1. Copy the example configuration files:

```bash
cp .env.example .env
cp routers.example.json routers.json
```

2. Set your `AGENT_TOKEN` in `.env`:

```env
AGENT_WS_URL=wss://hook.nettriage.net/agent/connect
AGENT_TOKEN=your-agent-token
ROUTERS_CONFIG_PATH=./routers.json
```

3. Add your routers to `routers.json` (the `id` field should match the router ID in your billing system, e.g., Splynx, for targeted lookups; otherwise the agent broadcasts in batches of 5):

```json
[
  {
    "id": "1",
    "name": "Core-Router-1",
    "baseUrl": "https://10.0.0.1",
    "user": "nettriage",
    "pass": "STRONG_PASSWORD_HERE"
  }
]
```

4. Start the prebuilt multi-arch image (`linux/amd64`, `linux/arm64`) from GHCR:

```bash
docker compose -f docker-compose.client.yml up -d
docker logs -f nettriage-agent
```

Or build locally from source:

```bash
docker compose up -d --build
```

## License

[MIT](LICENSE)
