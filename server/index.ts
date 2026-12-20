import express from 'express';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer } from 'http';
import * as si from 'systeminformation';
import { SecurityCollector, SecuritySnapshot } from './security-collector.js';

const app = express();
const server = createServer(app);
const wss = new WebSocketServer({ server });

// ─── Types ───────────────────────────────────────────────────────────────────
interface SystemSnapshot {
  timestamp: number;
  hostname: string;
  platform: string;
  osInfo: {
    distro: string;
    release: string;
    arch: string;
  };
  cpu: {
    manufacturer: string;
    brand: string;
    cores: number;
    speed: number;
    load: number;
    temperature: number | null;
  };
  memory: {
    total: number;
    used: number;
    free: number;
    usedPercent: number;
  };
  disk: {
    total: number;
    used: number;
    free: number;
    usedPercent: number;
  }[];
  network: {
    iface: string;
    rxSec: number;
    txSec: number;
  }[];
  processes: {
    total: number;
    running: number;
    blocked: number;
  };
  uptime: number;
}

interface ServiceEndpoint {
  name: string;
  url: string;
  status: 'up' | 'down' | 'unknown';
  latency: number | null;
}

// ─── Config ───────────────────────────────────────────────────────────────────
const HOST = '0.0.0.0';
const PORT = 18792;

// Infrastructure endpoints to monitor
const SERVICE_ENDPOINTS: ServiceEndpoint[] = [
  { name: 'BetterClaw HTTP', url: 'http://localhost:18789/health', status: 'unknown', latency: null },
  { name: 'BetterClaw HTTPS', url: 'http://localhost:18889', status: 'unknown', latency: null },
  { name: 'Claude Proxy', url: 'http://localhost:17870', status: 'unknown', latency: null },
  { name: 'PostgreSQL', url: 'postgresql://localhost:5432', status: 'unknown', latency: null },
  { name: 'Redis', url: 'redis://localhost:6379', status: 'unknown', latency: null },
  { name: 'MongoDB', url: 'mongodb://localhost:27017', status: 'unknown', latency: null },
  { name: 'ComfyUI', url: 'http://localhost:8188', status: 'unknown', latency: null },
  { name: 'SearXNG', url: 'http://localhost:36694', status: 'unknown', latency: null },
  { name: 'Plex', url: 'http://localhost:32400', status: 'unknown', latency: null },
  { name: 'Transmission', url: 'http://localhost:9091/transmission/web/', status: 'unknown', latency: null },
  { name: 'Docker', url: 'http://localhost:3000', status: 'unknown', latency: null },
  { name: 'llama-server', url: 'http://localhost:8080', status: 'unknown', latency: null },
  { name: 'Kokoro TTS', url: 'http://localhost:8880', status: 'unknown', latency: null },
];

// ─── Security Collector ──────────────────────────────────────────────────────
const securityCollector = new SecurityCollector();

securityCollector.on('data', (snapshot: SecuritySnapshot) => {
  broadcast({ type: 'security', security: snapshot });
});

securityCollector.start(5000);

// ─── Helpers ────────────────────────────────────────────────────────────��────
async function checkServiceHealth(endpoint: ServiceEndpoint): Promise<ServiceEndpoint> {
  const start = Date.now();
  try {
    if (endpoint.url.startsWith('postgresql://') ||
        endpoint.url.startsWith('redis://') ||
        endpoint.url.startsWith('mongodb://')) {
      return { ...endpoint, status: 'unknown', latency: null };
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3000);
    try {
      const response = await fetch(endpoint.url, {
        method: 'HEAD',
        signal: controller.signal,
        redirect: 'follow'
      });
      clearTimeout(timeout);
      return {
        ...endpoint,
        status: response.ok ? 'up' : 'down',
        latency: Date.now() - start
      };
    } catch {
      clearTimeout(timeout);
      return { ...endpoint, status: 'down', latency: Date.now() - start };
    }
  } catch {
    return { ...endpoint, status: 'unknown', latency: null };
  }
}

async function collectSystemData(): Promise<SystemSnapshot> {
  const [
    osData,
    cpuInfo,
    cpuLoad,
    cpuTemp,
    memData,
    diskData,
    netStats,
    processData,
    timeData,
  ] = await Promise.all([
    si.osInfo(),
    si.cpu(),
    si.currentLoad(),
    si.cpuTemperature(),
    si.mem(),
    si.fsSize(),
    si.networkStats(),
    si.processes(),
    si.time(),
  ]);

  const disks = diskData
    .filter(d => d.mount !== undefined && !d.mount.includes('/snap/'))
    .map(d => ({
      total: d.size,
      used: d.used,
      free: d.available,
      usedPercent: d.use > 0 ? d.use : 0,
    }));

  const network = netStats
    .filter(n => !n.iface.startsWith('lo') && n.operstate === 'up')
    .map(n => ({
      iface: n.iface,
      rxSec: n.rx_sec || 0,
      txSec: n.tx_sec || 0,
    }));

  return {
    timestamp: Date.now(),
    hostname: osData.hostname,
    platform: osData.platform,
    osInfo: {
      distro: osData.distro,
      release: osData.release,
      arch: osData.arch,
    },
    cpu: {
      manufacturer: cpuInfo.manufacturer,
      brand: cpuInfo.brand,
      cores: cpuInfo.cores,
      speed: cpuInfo.speed,
      load: cpuLoad.currentLoad,
      temperature: cpuTemp.main || null,
    },
    memory: {
      total: memData.total,
      used: memData.used,
      free: memData.free,
      usedPercent: (memData.used / memData.total) * 100,
    },
    disk: disks,
    network,
    processes: {
      total: processData.all,
      running: processData.running,
      blocked: processData.blocked,
    },
    uptime: timeData.uptime,
  };
}

// ─── WebSocket Broadcast ───────────────────────────────────────────────────────
function broadcast(data: object) {
  const message = JSON.stringify(data);
  wss.clients.forEach(client => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(message);
    }
  });
}

// ─── HTTP Routes ───────────────────────────────────────────────────────────────
app.use(express.static('public'));

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', timestamp: Date.now() });
});

app.get('/api/services', async (_req, res) => {
  const results = await Promise.all(
    SERVICE_ENDPOINTS.map(ep => checkServiceHealth(ep))
  );
  res.json({ services: results, timestamp: Date.now() });
});

app.get('/api/system', async (_req, res) => {
  try {
    const data = await collectSystemData();
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

app.get('/api/security', async (_req, res) => {
  try {
    const snapshot = await securityCollector.collect();
    res.json(snapshot);
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

// ─── WebSocket ─────────────────────────────────────────────────────────────────
wss.on('connection', async (ws) => {
  console.log('[WS] Client connected');

  try {
    const initialData = await collectSystemData();
    const serviceStatus = await Promise.all(
      SERVICE_ENDPOINTS.map(ep => checkServiceHealth(ep))
    );
    const securitySnapshot = await securityCollector.collect();
    ws.send(JSON.stringify({
      type: 'initial',
      system: initialData,
      services: serviceStatus,
      security: securitySnapshot,
    }));
  } catch (err) {
    console.error('[WS] Initial data error:', err);
  }

  ws.on('error', (err) => {
    console.error('[WS] Client error:', err.message);
  });

  ws.on('close', () => {
    console.log('[WS] Client disconnected');
  });
});

// ─── Main Loop ─────────────────────────────────────────────────────────────────
async function updateLoop() {
  try {
    const [systemData, serviceStatus] = await Promise.all([
      collectSystemData(),
      Promise.all(SERVICE_ENDPOINTS.map(ep => checkServiceHealth(ep))),
    ]);
    broadcast({ type: 'update', system: systemData, services: serviceStatus });
  } catch (err) {
    console.error('[Update] Error:', err);
  }
}

setInterval(updateLoop, 2000);

// ─── Start ─────────────────────────────────────────────────────────────────────
server.listen(PORT, HOST, () => {
  console.log(`[InfraMonitor] Running at http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
  console.log(`[InfraMonitor] WebSocket + Security monitoring active`);
});

// ─── Graceful Shutdown ─────────────────────────────────────────────────────────
function shutdown() {
  console.log('\n[InfraMonitor] Shutting down...');
  securityCollector.stop();
  wss.clients.forEach(client => client.close(1001, 'Server shutting down'));
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
