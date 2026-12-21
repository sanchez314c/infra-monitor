# infra-monitor

Real-time homelab infrastructure monitoring dashboard.

## Stack

- Node.js + TypeScript (ESM, strict mode)
- Express 4 (HTTP) + ws (WebSocket)
- systeminformation (metrics)
- Frontend: single HTML file, no framework, inline CSS+JS
- Dev: tsx watch mode
- Build: tsc

## Structure

```
server/index.ts              - Express + WS server, system collection, health checks
server/security-collector.ts - Security monitoring (auth logs, port scans, threats, anomalies)
public/index.html            - Single-page dashboard
```

## Commands

```bash
npm run dev      # tsx watch server/index.ts
npm run build    # tsc
npm start        # node dist/server/index.js
npm test         # vitest
```

## Port

18792 (hardcoded in server/index.ts line 63)

## Key Design Decisions

- No framework frontend: keeps it zero-build, fast to iterate
- SecurityCollector extends EventEmitter: decoupled from main server loop
- Threat DB persisted to /tmp/ JSON: survives restarts within same boot
- 2s system update, 5s security update: balances freshness vs load
- Database endpoints (pg/redis/mongo) show "unknown" since HTTP HEAD doesn't work on them
