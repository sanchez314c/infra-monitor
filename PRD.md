# Product Requirements Document: infra-monitor

## Overview

Real-time homelab infrastructure monitoring dashboard. Single-page web app backed by a Node.js/TypeScript server that collects system metrics, monitors service endpoints, and performs security analysis. Communicates with the browser via WebSocket for live 2-second updates.

## Problem Statement

Homelab environments run dozens of services (AI gateways, databases, media servers, proxies) across multiple machines. Without centralized monitoring, service outages, security events, and resource exhaustion go unnoticed until they cause cascading failures.

## Target User

Solo homelab operator (the author) managing a multi-service Linux infrastructure. Needs at-a-glance visibility into system health, service status, and security posture.

## Architecture

```
Browser (public/index.html)
  ↕ WebSocket (ws://host:18792)
Express Server (server/index.ts)
  ├── systeminformation lib → CPU, Memory, Disk, Network, Processes
  ├── Service health checks → HTTP HEAD to 13 endpoints
  └── SecurityCollector (server/security-collector.ts)
        ├── Auth log parser (/var/log/auth.log)
        ├── Port scan detection (SYN_SENT/SYN_RECV grouping)
        ├── Suspicious connection analyzer (external IPs to dangerous ports)
        ├── Open port inventory
        ├── Firewall status (ufw/iptables)
        ├── Auth stats (failed/success 24h/1h)
        ├── Threat intel DB (persistent JSON, /tmp/)
        └── Anomaly detection (rolling mean + 3-sigma)
```

## Core Features

### 1. System Metrics (real-time)
- CPU load gauge + temperature + core count
- Memory usage bar + percentage
- Disk usage per mount (excludes snap)
- Network throughput per interface (RX/TX bytes/sec)
- Process counts (total, running, blocked)
- System uptime

### 2. Service Endpoint Monitoring
- 13 pre-configured local services (BetterClaw, Claude Proxy, PostgreSQL, Redis, MongoDB, ComfyUI, SearXNG, Plex, Transmission, Docker, llama-server, Kokoro TTS)
- HTTP HEAD health checks with 3s timeout
- Status: up/down/unknown + latency in ms
- Database protocols (pg, redis, mongo) show "unknown" (no TCP probe yet)

### 3. Security Monitoring
- Failed SSH login parsing from auth.log
- Port scan detection (10+ SYN connections from same IP)
- Suspicious external connections to dangerous ports
- Open port inventory sorted by threat level
- Firewall status (ufw/iptables)
- Auth statistics (failed/success last hour and 24h)
- Threat intel database (persistent, tracks repeat offenders)
- Anomaly detection (CPU spikes >80%, memory >90%, disk jumps >5%)

### 4. Real-time Communication
- WebSocket server on same HTTP port
- Initial payload: full system + services + security snapshot
- Update loop: system + services every 2s
- Security collector: emits every 5s

### 5. REST API
- `GET /api/health` - server health check
- `GET /api/services` - current service status
- `GET /api/system` - current system metrics
- `GET /api/security` - current security snapshot

## Technical Stack

| Layer | Technology |
|-------|-----------|
| Runtime | Node.js (ESM) |
| Language | TypeScript (strict, ES2022 target) |
| HTTP | Express 4.18 |
| WebSocket | ws 8.16 |
| System Data | systeminformation 5.21 |
| Dev Runner | tsx 4.7 (watch mode) |
| Build | tsc (TypeScript compiler) |

## Frontend

Single `public/index.html` file. No build step, no framework. Inline CSS + JS.

- Design: dark theme, monospace/sans-serif fonts (JetBrains Mono, Inter)
- Layout: 12-column CSS grid, responsive breakpoints at 1200px and 768px
- Live: WebSocket auto-reconnect (3s delay)
- Components: CPU gauge (SVG ring), memory bar, disk list, network throughput bars, service status grid

## Configuration

- Port: 18792 (hardcoded)
- Host: 0.0.0.0
- Update interval: 2s (system), 5s (security)
- Service timeout: 3s
- Threat DB: /tmp/infra-monitor-threat-ips.json
- Events DB: /tmp/infra-monitor-events.json (defined but unused)
- Auth cache: /tmp/infra-monitor-auth-cache.json (defined but unused)

## Known Gaps / Issues

1. **No tests** - Zero test coverage
2. **No .env / config file** - Port and endpoints hardcoded
3. **Database probes missing** - PostgreSQL, Redis, MongoDB show "unknown" always
4. **Security section not rendered in UI** - Frontend only shows system + services, security data is collected but never displayed
5. **Unused file constants** - EVENTS_FILE, AUTH_CACHE_FILE defined but never used
6. **No run-source script** - Missing self-contained startup script
7. **`formatBytes` unused** - Helper defined in server but only used client-side
8. **`si.osInfo()` called twice** - Lines 143-144 duplicate the same call
9. **`cpuLoad.cpus[0]?.manufacturer`** - currentLoad response doesn't have manufacturer/brand/speed on cpu items (wrong type assumption)
10. **`detectAnomalies` type mismatch** - Takes `si.Systeminformation.SystemData` but receives partial `si.get()` result cast as `any`
11. **No graceful WebSocket close** - Server shuts down without closing WS connections
12. **Threat DB uses usernames as "countries"** - Field naming mismatch in `updateThreatDB`

## File Map

```
infra-monitor/
├── package.json          - Project metadata + scripts
├── package-lock.json     - Dependency lock
├── tsconfig.json         - TypeScript config
├── .gitignore            - Standard ignores
├── public/
│   └── index.html        - Single-page dashboard (inline CSS+JS, 670 lines)
└── server/
    ├── index.ts          - Express + WS server, metrics collection, health checks (304 lines)
    └── security-collector.ts - Security monitoring module (577 lines)
```

## Success Metrics

- Dashboard loads and displays live data within 2 seconds of connection
- All healthy services show "up" with sub-100ms latency
- Security events surface within one collection cycle (5s)
- Zero false positives on anomaly detection under normal load
