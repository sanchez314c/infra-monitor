import * as si from 'systeminformation';
import * as fs from 'fs';
import * as readline from 'readline';
import { EventEmitter } from 'events';

export interface FailedLogin {
  timestamp: number;
  sourceIp: string;
  username: string;
  protocol: string;
  attempts: number;
  country?: string;
}

export interface SuspiciousConnection {
  timestamp: number;
  localPort: number;
  remoteIp: string;
  state: string;
  processName?: string;
  threatLevel: 'low' | 'medium' | 'high' | 'critical';
  reason: string;
}

export interface SecurityEvent {
  id: string;
  timestamp: number;
  type: 'auth_failure' | 'auth_success' | 'port_scan' | 'anomaly' | 'service_change' | 'new_process' | 'threat';
  severity: 'info' | 'warning' | 'critical';
  source: string;
  message: string;
  raw?: string;
}

export interface ThreatIntel {
  ip: string;
  attempts: number;
  firstSeen: number;
  lastSeen: number;
  countries: string[];
  blocked: boolean;
}

export interface SecuritySnapshot {
  timestamp: number;
  failedLogins: FailedLogin[];
  suspiciousConnections: SuspiciousConnection[];
  events: SecurityEvent[];
  threats: ThreatIntel[];
  openPorts: { port: number; process: string; protocol: string; threatLevel: string }[];
  firewallStatus: { active: boolean; rules: number; blockedIn: number; blockedOut: number };
  authStats: { failed24h: number; success24h: number; failedHour: number };
  anomalies: { type: string; value: number; threshold: number; severity: string }[];
}

const THREAT_IPS_FILE = '/tmp/infra-monitor-threat-ips.json';
const EVENTS_FILE = '/tmp/infra-monitor-events.json';
const AUTH_CACHE_FILE = '/tmp/infra-monitor-auth-cache.json';

// ─── Threat Intel DB ─────────────────────────────────────────────────────────
function loadThreatDB(): Map<string, ThreatIntel> {
  try {
    if (fs.existsSync(THREAT_IPS_FILE)) {
      const data = JSON.parse(fs.readFileSync(THREAT_IPS_FILE, 'utf8'));
      return new Map(Object.entries(data));
    }
  } catch {}
  return new Map();
}

function saveThreatDB(db: Map<string, ThreatIntel>) {
  try {
    fs.writeFileSync(THREAT_IPS_FILE, JSON.stringify(Object.fromEntries(db)));
  } catch {}
}

// ─── Auth Log Parser ──────────────────────────────────────────────────────────
function parseAuthLog(): FailedLogin[] {
  const logPaths = [
    '/var/log/auth.log',
    '/var/log/secure',
    '/var/log/auth.log.1',
  ];

  const failedLogins: FailedLogin[] = [];
  const seen = new Set<string>();

  for (const logPath of logPaths) {
    try {
      if (!fs.existsSync(logPath)) continue;

      const rl = readline.createInterface({
        input: fs.createReadStream(logPath),
        crlfDelay: Infinity,
      });

      const lines: string[] = [];
      for await (const line of rl) {
        lines.push(line);
      }

      // Last 500 lines only for performance
      const recentLines = lines.slice(-500);

      for (const line of recentLines) {
        // Failed password / Failed publickey
        const failedMatch = line.match(/Failed password(?: for (\S+))? from (\S+)(\s+port (\d+))?(?: (\w+))?/);
        if (failedMatch) {
          const username = failedMatch[1] || 'unknown';
          const ip = failedMatch[2];
          const port = failedMatch[4] || '';
          const protocol = failedMatch[5] || 'ssh';
          const key = `${ip}:${username}:${protocol}`;
          if (!seen.has(key)) {
            seen.add(key);
            failedLogins.push({
              timestamp: parseTimestamp(line) || Date.now(),
              sourceIp: ip,
              username,
              protocol,
              attempts: 1,
            });
          }
        }

        // Invalid user attempts
        const invalidMatch = line.match(/Invalid user (\S+) from (\S+)/);
        if (invalidMatch) {
          const username = invalidMatch[1];
          const ip = invalidMatch[2];
          const key = `invalid:${ip}:${username}`;
          if (!seen.has(key)) {
            seen.add(key);
            failedLogins.push({
              timestamp: parseTimestamp(line) || Date.now(),
              sourceIp: ip,
              username,
              protocol: 'ssh',
              attempts: 1,
            });
          }
        }
      }
    } catch {}
  }

  return failedLogins;
}

function parseTimestamp(line: string): number | null {
  // Try standard syslog format: "Mar 15 22:31:05"
  const months: Record<string, number> = {
    Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
    Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
  };
  const match = line.match(/^(\w{3})\s+(\d+)\s+(\d{2}):(\d{2}):(\d{2})/);
  if (match) {
    const month = months[match[1]];
    const day = parseInt(match[2]);
    const hour = parseInt(match[3]);
    const min = parseInt(match[4]);
    const sec = parseInt(match[5]);
    const now = new Date();
    // If month is in the future, it's from last year
    const year = month > now.getMonth() ? now.getFullYear() - 1 : now.getFullYear();
    return new Date(year, month, day, hour, min, sec).getTime();
  }
  return null;
}

// ─── Port Scanner Detection ───────────────────────────────────────────────────
function detectPortScans(connections: si.Connection[], recentWindowMs = 60000): SecurityEvent[] {
  const events: SecurityEvent[] = [];
  const now = Date.now();

  // Group connections by remote IP
  const byIp = new Map<string, number>();
  for (const conn of connections) {
    if (conn.state === 'SYN_SENT' || conn.state === 'SYN_RECV') {
      const count = byIp.get(conn.peer) || 0;
      byIp.set(conn.peer, count + 1);
    }
  }

  for (const [ip, count] of byIp) {
    if (count >= 10) {
      events.push({
        id: `pscan-${ip}-${now}`,
        timestamp: now,
        type: 'port_scan',
        severity: count >= 20 ? 'critical' : 'warning',
        source: ip,
        message: `Possible port scan from ${ip}: ${count} pending connections to multiple ports`,
      });
    }
  }

  return events;
}

// ─── Suspicious Connection Analyzer ─────────────────────────────────────────
const DANGEROUS_PORTS: Record<number, { name: string; threatLevel: string }> = {
  22: { name: 'SSH', threatLevel: 'low' },
  23: { name: 'Telnet', threatLevel: 'high' },
  445: { name: 'SMB', threatLevel: 'high' },
  3389: { name: 'RDP', threatLevel: 'medium' },
  3306: { name: 'MySQL', threatLevel: 'medium' },
  5432: { name: 'PostgreSQL', threatLevel: 'medium' },
  27017: { name: 'MongoDB', threatLevel: 'medium' },
  6379: { name: 'Redis', threatLevel: 'high' },
  11211: { name: 'Memcached', threatLevel: 'high' },
  18889: { name: 'BetterClaw', threatLevel: 'low' },
  17870: { name: 'ClaudeProxy', threatLevel: 'low' },
  8080: { name: 'HTTP-Alt', threatLevel: 'low' },
  8443: { name: 'HTTPS-Alt', threatLevel: 'low' },
  3000: { name: 'Docker', threatLevel: 'medium' },
  2375: { name: 'Docker-API', threatLevel: 'critical' },
  2376: { name: 'Docker-TLS', threatLevel: 'critical' },
  32400: { name: 'Plex', threatLevel: 'low' },
};

function analyzeConnections(connections: si.Connection[]): SuspiciousConnection[] {
  const suspicious: SuspiciousConnection[] = [];

  for (const conn of connections) {
    if (!conn.peer) continue;

    // External connections (not 10.x, 172.16-31.x, 192.168.x)
    const isExternal = !conn.peer.match(/^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/);
    if (!isExternal) continue;

    const portInfo = DANGEROUS_PORTS[conn.lport];
    let threatLevel: SuspiciousConnection['threatLevel'] = 'low';
    let reason = 'External connection to standard port';

    if (conn.state === 'SYN_SENT' || conn.state === 'SYN_RECV') {
      threatLevel = 'medium';
      reason = 'Unestablished external connection (possible scan)';
    }

    if (portInfo) {
      if (portInfo.threatLevel === 'critical') threatLevel = 'critical';
      else if (portInfo.threatLevel === 'high' && threatLevel !== 'critical') threatLevel = 'high';
      reason = `External connection to ${portInfo.name} (port ${conn.lport})`;
    }

    suspicious.push({
      timestamp: Date.now(),
      localPort: conn.lport,
      remoteIp: conn.peer,
      state: conn.state,
      processName: conn.pid ? String(conn.pid) : undefined,
      threatLevel,
      reason,
    });
  }

  return suspicious;
}

// ─── Open Ports ──────────────────────────────────────────────────────────────
async function getOpenPorts(): Promise<SecuritySnapshot['openPorts']> {
  try {
    const ports = await si.networkConnections();
    const lports = new Map<number, { process: string; protocol: string }>();

    for (const p of ports) {
      if (p.lport && !lports.has(p.lport)) {
        lports.set(p.lport, {
          process: p.pid ? String(p.pid) : 'unknown',
          protocol: p.protocol || 'tcp',
        });
      }
    }

    return Array.from(lports.entries()).map(([port, info]) => ({
      port,
      process: info.process,
      protocol: info.protocol,
      threatLevel: DANGEROUS_PORTS[port]?.threatLevel || 'low',
    })).sort((a, b) => {
      const threatOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      return (threatOrder[a.threatLevel as keyof typeof threatOrder] || 3) -
             (threatOrder[b.threatLevel as keyof typeof threatOrder] || 3);
    });
  } catch {
    return [];
  }
}

// ─── Firewall Status ─────────────────────────────────────────────────────────
async function getFirewallStatus(): Promise<SecuritySnapshot['firewallStatus']> {
  const result: SecuritySnapshot['firewallStatus'] = {
    active: false,
    rules: 0,
    blockedIn: 0,
    blockedOut: 0,
  };

  try {
    // Check ufw status
    const { stdout } = await runCommand('which ufw && ufw status verbose 2>/dev/null || echo "not installed"');
    if (stdout.includes('Status: active')) {
      result.active = true;
      const lines = stdout.split('\n');
      for (const line of lines) {
        if (line.includes('Default denyPolicy')) {
          result.blockedIn = line.includes('incoming') ? -1 : result.blockedIn;
        }
        if (line.match(/\d+\s+(DENY|REJECT)\s+in/)) result.blockedIn++;
        if (line.match(/\d+\s+(DENY|REJECT)\s+out/)) result.blockedOut++;
      }
      const rulesMatch = stdout.match(/(\d+)\s+rules?\s+installed/);
      if (rulesMatch) result.rules = parseInt(rulesMatch[1]);
    }
  } catch {}

  // Also check iptables
  try {
    if (!result.active) {
      const { stdout } = await runCommand('iptables -L -n 2>/dev/null | grep -c "^Chain" || echo 0');
      if (parseInt(stdout.trim()) > 0) {
        result.active = true;
        const { stdout: countOut } = await runCommand('iptables -L -n 2>/dev/null | grep -c DROP || echo 0');
        result.blockedIn = parseInt(countOut.trim()) || 0;
        result.rules = parseInt(stdout.trim()) || 0;
      }
    }
  } catch {}

  return result;
}

function runCommand(cmd: string): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const { execSync } = require('child_process');
    try {
      const stdout = execSync(cmd, { timeout: 3000, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
      resolve({ stdout: String(stdout), stderr: '' });
    } catch (e: any) {
      resolve({ stdout: '', stderr: String(e) });
    }
  });
}

// ─── Auth Stats ──────────────────────────────────────────────────────────────
function getAuthStats(logPaths: string[]): { failed24h: number; success24h: number; failedHour: number } {
  const now = Date.now();
  const hourAgo = now - 3600000;
  const dayAgo = now - 86400000;
  let failed24h = 0, success24h = 0, failedHour = 0;

  for (const logPath of logPaths) {
    try {
      if (!fs.existsSync(logPath)) continue;
      const stats = fs.statSync(logPath);
      if (stats.size > 10 * 1024 * 1024) continue; // Skip huge logs

      const content = fs.readFileSync(logPath, 'utf8');
      const lines = content.split('\n').slice(-1000); // Last 1000 lines

      for (const line of lines) {
        const ts = parseTimestamp(line);
        if (ts === null || ts < dayAgo) continue;

        if (line.includes('Failed password') || line.includes('Invalid user')) {
          failed24h++;
          if (ts > hourAgo) failedHour++;
        }
        if (line.includes('Accepted password') || line.includes('Accepted publickey')) {
          success24h++;
        }
      }
    } catch {}
  }

  return { failed24h, success24h, failedHour };
}

// ─── Threat Intel ────────────────────────────────────────────────────────────
function updateThreatDB(logins: FailedLogin[]): ThreatIntel[] {
  const db = loadThreatDB();
  const now = Date.now();

  for (const login of logins) {
    const existing = db.get(login.sourceIp);
    if (existing) {
      existing.attempts += login.attempts;
      existing.lastSeen = now;
      if (login.username && !existing.countries.includes(login.username)) {
        existing.countries.push(login.username);
      }
    } else {
      db.set(login.sourceIp, {
        ip: login.sourceIp,
        attempts: login.attempts,
        firstSeen: now,
        lastSeen: now,
        countries: login.username ? [login.username] : [],
        blocked: false,
      });
    }
  }

  saveThreatDB(db);

  // Return top threats (IPs with 3+ failed attempts)
  return Array.from(db.values())
    .filter(t => t.attempts >= 3 && now - t.lastSeen < 3600000) // Active in last hour
    .sort((a, b) => b.attempts - a.attempts)
    .slice(0, 20);
}

// ─── Anomaly Detection ───────────────────────────────────────────────────────
interface BaselineMetrics {
  cpuMean: number;
  cpuStd: number;
  memMean: number;
  memStd: number;
  diskMean: number;
  diskStd: number;
}

const baseline: BaselineMetrics = {
  cpuMean: 0, cpuStd: 0, memMean: 0, memStd: 0, diskMean: 0, diskStd: 0,
};
const history: { cpu: number; mem: number; disk: number; ts: number }[] = [];
const HISTORY_SIZE = 30;

function detectAnomalies(system: si.Systeminformation.SystemData): SecuritySnapshot['anomalies'] {
  const anomalies: SecuritySnapshot['anomalies'] = [];

  // Collect history
  const cpuLoad = system.cpu.currentLoad || 0;
  const memUsed = (system.mem.used / system.mem.total) * 100;
  const diskUsed = system.disks[0]?.use || 0;
  const now = Date.now();

  history.push({ cpu: cpuLoad, mem: memUsed, disk: diskUsed, ts: now });
  if (history.length > HISTORY_SIZE) history.shift();

  if (history.length >= 5) {
    // Compute rolling mean and std
    const cpuMean = history.reduce((s, h) => s + h.cpu, 0) / history.length;
    const cpuStd = Math.sqrt(history.reduce((s, h) => s + (h.cpu - cpuMean) ** 2, 0) / history.length);
    const memMean = history.reduce((s, h) => s + h.mem, 0) / history.length;
    const memStd = Math.sqrt(history.reduce((s, h) => s + (h.mem - memMean) ** 2, 0) / history.length);

    // CPU anomaly: current > mean + 3*std (and not trivial)
    if (cpuLoad > cpuMean + 3 * Math.max(cpuStd, 5) && cpuLoad > 80) {
      anomalies.push({
        type: 'cpu_spike',
        value: cpuLoad,
        threshold: cpuMean + 3 * Math.max(cpuStd, 5),
        severity: cpuLoad > 95 ? 'critical' : 'warning',
      });
    }

    // Memory anomaly
    if (memUsed > memMean + 3 * Math.max(memStd, 3) && memUsed > 90) {
      anomalies.push({
        type: 'memory_spike',
        value: memUsed,
        threshold: memMean + 3 * Math.max(memStd, 3),
        severity: memUsed > 98 ? 'critical' : 'warning',
      });
    }

    // Sudden disk usage jump
    if (history.length >= 2) {
      const diskDelta = diskUsed - history[Math.max(0, history.length - 5)].disk;
      if (diskDelta > 5) { // >5% jump in short time
        anomalies.push({
          type: 'disk_jump',
          value: diskDelta,
          threshold: 5,
          severity: diskDelta > 15 ? 'critical' : 'warning',
        });
      }
    }
  }

  return anomalies;
}

// ─── Security Collector Class ───────────────────────────────────────────────
export class SecurityCollector extends EventEmitter {
  private running = false;
  private intervalId: NodeJS.Timeout | null = null;

  async collect(): Promise<SecuritySnapshot> {
    const logPaths = [
      '/var/log/auth.log',
      '/var/log/secure',
    ];

    const [
      connections,
      system,
      openPorts,
      firewallStatus,
    ] = await Promise.all([
      si.networkConnections(),
      si.get({
        cpu: ['currentLoad'],
        mem: ['used', 'total'],
        disk: ['size', 'used', 'use'],
      }),
      getOpenPorts(),
      getFirewallStatus(),
    ]);

    const failedLogins = parseAuthLog();
    const threats = updateThreatDB(failedLogins);
    const suspiciousConnections = analyzeConnections(connections);
    const portScanEvents = detectPortScans(connections);
    const authStats = getAuthStats(logPaths);
    const anomalies = detectAnomalies(system as any);

    // Build recent events from failed logins
    const loginEvents: SecurityEvent[] = failedLogins.slice(0, 10).map(fl => ({
      id: `fl-${fl.sourceIp}-${fl.timestamp}`,
      timestamp: fl.timestamp,
      type: 'auth_failure',
      severity: threats.find(t => t.ip === fl.sourceIp)?.attempts && threats.find(t => t.ip === fl.sourceIp)!.attempts > 5 ? 'critical' : 'warning',
      source: fl.sourceIp,
      message: `Failed ${fl.protocol} login for '${fl.username}'`,
    }));

    const anomalyEvents: SecurityEvent[] = anomalies.map(a => ({
      id: `anomaly-${a.type}-${Date.now()}`,
      timestamp: Date.now(),
      type: 'anomaly',
      severity: a.severity as SecurityEvent['severity'],
      source: 'system',
      message: `${a.type}: ${a.value.toFixed(1)}% (threshold: ${a.threshold.toFixed(1)}%)`,
    }));

    const allEvents = [...anomalyEvents, ...loginEvents, ...portScanEvents]
      .sort((a, b) => b.timestamp - a.timestamp)
      .slice(0, 50);

    return {
      timestamp: Date.now(),
      failedLogins: failedLogins.slice(0, 20),
      suspiciousConnections: suspiciousConnections.slice(0, 20),
      events: allEvents,
      threats,
      openPorts,
      firewallStatus,
      authStats,
      anomalies,
    };
  }

  start(intervalMs = 5000) {
    this.running = true;
    this.intervalId = setInterval(async () => {
      if (!this.running) return;
      try {
        const snapshot = await this.collect();
        this.emit('data', snapshot);
      } catch (err) {
        console.error('[SecurityCollector] Error:', err);
      }
    }, intervalMs);
  }

  stop() {
    this.running = false;
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }
}
