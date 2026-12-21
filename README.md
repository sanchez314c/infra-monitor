> **IN PROGRESS. USE AT YOUR OWN RISK.**
> This project is unfinished and changes without notice.

# infra-monitor

Real-time homelab infrastructure monitoring dashboard. Tracks system metrics, service health, and security events through a WebSocket-powered single-page interface.

## What it does

- Live CPU, memory, disk, and network metrics (2s refresh)
- Health checks against 13 local services (Express, databases, AI tools, media)
- Security monitoring: failed SSH logins, port scans, suspicious connections, anomaly detection
- Threat intelligence database tracking repeat offenders
- REST API for programmatic access

## Quick Start

```bash
npm install
npm run dev
```

Open `http://localhost:18792` in a browser.

## Production

```bash
npm run build
npm start
```

Or use the run script:

```bash
./run-source-linux.sh
```

## Stack

- Node.js + TypeScript (ESM)
- Express 4 + ws (WebSocket)
- systeminformation (system metrics)
- Single-page HTML frontend (no framework, no build step)

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /api/health` | Server health check |
| `GET /api/system` | Current system metrics |
| `GET /api/services` | Service endpoint status |
| `GET /api/security` | Security snapshot |

## Port

Default: `18792` (configured in `server/index.ts`)

## Architecture

```
Browser ──WebSocket──► Express Server
                         ├── systeminformation (CPU/mem/disk/net)
                         ├── HTTP health probes (13 services)
                         └── SecurityCollector
                               ├── auth.log parser
                               ├── port scan detection
                               ├── connection analyzer
                               └── anomaly detection
```

## License

MIT
