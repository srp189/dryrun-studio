import crypto from 'node:crypto';

const DEFAULT_ACTIVE_MS = 60 * 1000;
const DEFAULT_IDLE_MS = 5 * 60 * 1000;
const DEFAULT_BRUTE_THRESHOLD = 5;
const DEFAULT_MAX_SESSIONS = 200;
const DEFAULT_MAX_AUTH_EVENTS = 50;

const ASSET_EXT_RE = /\.(?:css|js|mjs|cjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|json|xml|txt)$/i;

export function generateVisitorId() {
  return crypto.randomBytes(12).toString('hex');
}

export function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== 'string') return out;
  const parts = cookieHeader.split(';');
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i].trim();
    if (!raw) continue;
    const eq = raw.indexOf('=');
    if (eq <= 0) continue;
    const k = raw.slice(0, eq).trim();
    const v = raw.slice(eq + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

export function buildVisitorCookieHeader(visitorId, opts = {}) {
  const safeId = String(visitorId || generateVisitorId()).replace(/[^a-fA-F0-9_-]/g, "");
  const secure = opts.secure !== false;
  const maxAgeSec = Math.max(60, Math.min(86400, Number(opts.maxAgeSec || 3600)));
  const name = secure ? '__Host-dryrun_vid' : 'dryrun_vid';
  let hdr = name + '=' + safeId + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + maxAgeSec;
  if (secure) hdr += '; Secure';
  return hdr;
}

export function extractVisitorId(req, fallbackKey = "") {
  const cookies = parseCookies(req && req.headers ? req.headers.cookie : "");
  const cand = cookies['__Host-dryrun_vid'] || cookies['dryrun_vid'] || '';
  if (/^[a-fA-F0-9_-]{12,64}$/.test(cand)) return cand;
  const seed = String(fallbackKey || '') + '|' + String((req && req.headers && req.headers['user-agent']) || '');
  return 'anon-' + crypto.createHash('sha256').update(seed).digest('hex').slice(0, 12);
}

export function summarizeUserAgent(ua) {
  const s = String(ua || '');
  if (!s) return 'Unknown';
  const isMob = /Mobile|Android|iPhone|iPad/i.test(s);
  if (/Edg\//i.test(s)) return isMob ? 'Mobile Edge' : 'Edge';
  if (/OPR\//i.test(s)) return isMob ? 'Mobile Opera' : 'Opera';
  if (/Firefox\//i.test(s)) return isMob ? 'Mobile Firefox' : 'Firefox';
  if (/Chrome\//i.test(s) && !/Edg\//i.test(s)) return isMob ? 'Mobile Chrome' : 'Chrome';
  if (/Safari\//i.test(s) && !/Chrome\//i.test(s)) return isMob ? 'Mobile Safari' : 'Safari';
  if (/curl|wget|python|node|bot|spider/i.test(s)) return 'CLI/Bot';
  return isMob ? 'Mobile' : 'Browser';
}

function normalizePath(rawUrl) {
  const s = String(rawUrl || '/').split('?')[0].split('#')[0] || '/';
  return s.startsWith('/') ? s : '/' + s;
}

function isNoiseRoute(p) {
  if (!p || p.startsWith('/__dryrun_')) return true;
  return ASSET_EXT_RE.test(p);
}

export function createTunnelMetrics(options = {}) {
  const activeWindowMs = Number(options.activeWindowMs || DEFAULT_ACTIVE_MS);
  const idleWindowMs = Number(options.idleWindowMs || DEFAULT_IDLE_MS);
  const bruteForceThreshold = Number(options.bruteForceThreshold || DEFAULT_BRUTE_THRESHOLD);
  const maxSessions = Number(options.maxSessions || DEFAULT_MAX_SESSIONS);
  const maxAuthEvents = Number(options.maxAuthEvents || DEFAULT_MAX_AUTH_EVENTS);

  let startedAt = Date.now();
  let loginAttempts = 0;
  let loginSuccess = 0;
  let loginFailed = 0;
  let totalRequests = 0;
  let totalPageViews = 0;
  const sessions = new Map();
  const ipFailures = new Map();
  const recentAuthEvents = [];

  function pruneOldestIfFull() {
    if (sessions.size < maxSessions) return;
    let oldestKey = null;
    let oldestTs = Infinity;
    for (const [k, s] of sessions.entries()) {
      if (s.lastSeenAt < oldestTs) {
        oldestTs = s.lastSeenAt;
        oldestKey = k;
      }
    }
    if (oldestKey !== null) sessions.delete(oldestKey);
  }

  function upsertSession(id, maskedIp, ua, ts, authenticated) {
    const key = String(id || maskedIp || "unknown");
    let s = sessions.get(key);
    if (!s) {
      pruneOldestIfFull();
      s = {
        id: key,
        maskedIp: String(maskedIp || 'unknown'),
        browser: summarizeUserAgent(ua),
        firstSeenAt: ts,
        lastSeenAt: ts,
        loginAt: authenticated ? ts : 0,
        authenticated: Boolean(authenticated),
        lastRoute: '/',
        requests: 0,
        pageViews: 0
      };
      sessions.set(key, s);
    } else {
      s.lastSeenAt = ts;
      if (maskedIp) s.maskedIp = String(maskedIp);
      if (ua && s.browser === 'Unknown') s.browser = summarizeUserAgent(ua);
      if (authenticated) {
        s.authenticated = true;
        if (!s.loginAt) s.loginAt = ts;
      }
    }
    return s;
  }

  function pushAuthEvent(evt) {
    recentAuthEvents.unshift(evt);
    if (recentAuthEvents.length > maxAuthEvents) {
      recentAuthEvents.length = maxAuthEvents;
    }
  }

  function recordAuthAttempt(evt = {}) {
    const ts = Number(evt.now || Date.now());
    const maskedIp = String(evt.maskedIp || evt.ip || 'unknown');
    const ipKey = String(evt.ip || maskedIp);
    const success = Boolean(evt.success);
    const reason = String(evt.reason || (success ? 'PIN verified' : 'Invalid PIN'));
    const ua = evt.userAgent || "";

    loginAttempts += 1;
    if (success) {
      loginSuccess += 1;
      ipFailures.delete(ipKey);
      const vid = evt.visitorId || generateVisitorId();
      upsertSession(vid, maskedIp, ua, ts, true);
      pushAuthEvent({ ts, maskedIp, browser: summarizeUserAgent(ua), success: true, reason });
      return { visitorId: vid, bruteForceAlert: false };
    }

    loginFailed += 1;
    const prev = ipFailures.get(ipKey) || { count: 0, maskedIp, lastFailedAt: ts };
    prev.count += 1;
    prev.maskedIp = maskedIp;
    prev.lastFailedAt = ts;
    ipFailures.set(ipKey, prev);
    pushAuthEvent({ ts, maskedIp, browser: summarizeUserAgent(ua), success: false, reason, failStreak: prev.count });
    return { visitorId: null, bruteForceAlert: prev.count >= bruteForceThreshold, failStreak: prev.count };
  }

  function recordRequest(evt = {}) {
    const ts = Number(evt.now || Date.now());
    const maskedIp = String(evt.maskedIp || evt.ip || 'unknown');
    const method = String(evt.method || 'GET').toUpperCase();
    const status = Number(evt.status || 200);
    const route = normalizePath(evt.path);
    const authenticated = evt.authenticated !== false;
    const vid = evt.visitorId || maskedIp;

    totalRequests += 1;
    if (!authenticated) return;

    const s = upsertSession(vid, maskedIp, evt.userAgent || "", ts, true);
    s.requests += 1;
    if (method === "GET" && status >= 200 && status < 400 && !isNoiseRoute(route)) {
      s.pageViews += 1;
      s.lastRoute = route;
      totalPageViews += 1;
    }
  }

  function getSnapshot(now = Date.now()) {
    const ts = Number(now || Date.now());
    let activeUsers = 0;
    let idleUsers = 0;
    let leftUsers = 0;
    const visitors = [];

    for (const s of sessions.values()) {
      const ageMs = Math.max(0, ts - s.lastSeenAt);
      let status = 'left';
      if (ageMs <= activeWindowMs) {
        status = 'active';
        activeUsers += 1;
      } else if (ageMs <= idleWindowMs) {
        status = 'idle';
        idleUsers += 1;
      } else {
        leftUsers += 1;
      }
      visitors.push({
        id: s.id.slice(0, 12),
        maskedIp: s.maskedIp,
        browser: s.browser,
        status,
        lastRoute: s.lastRoute,
        lastSeenAgoSec: Math.floor(ageMs / 1000),
        loginAt: s.loginAt,
        requests: s.requests,
        pageViews: s.pageViews
      });
    }

    const rank = { active: 0, idle: 1, left: 2 };
    visitors.sort((a, b) => (rank[a.status] - rank[b.status]) || (a.lastSeenAgoSec - b.lastSeenAgoSec));

    const bruteForceAlerts = [];
    for (const entry of ipFailures.values()) {
      if (entry.count >= bruteForceThreshold) {
        bruteForceAlerts.push({
          maskedIp: entry.maskedIp,
          failures: entry.count,
          lastFailedAt: entry.lastFailedAt
        });
      }
    }
    bruteForceAlerts.sort((a, b) => b.failures - a.failures);

    return {
      startedAt,
      activeWindowSec: Math.round(activeWindowMs / 1000),
      idleWindowSec: Math.round(idleWindowMs / 1000),
      activeUsers,
      idleUsers,
      leftUsers,
      uniqueVisitors: sessions.size,
      loginAttempts,
      loginSuccess,
      loginFailed,
      totalRequests,
      totalPageViews,
      bruteForceAlerts,
      visitors: visitors.slice(0, 50),
      recentAuthEvents: recentAuthEvents.slice(0, 20)
    };
  }

  function reset() {
    startedAt = Date.now();
    loginAttempts = 0;
    loginSuccess = 0;
    loginFailed = 0;
    totalRequests = 0;
    totalPageViews = 0;
    sessions.clear();
    ipFailures.clear();
    recentAuthEvents.length = 0;
  }

  return { recordAuthAttempt, recordRequest, getSnapshot, reset };
}

export const tunnelMetrics = createTunnelMetrics();
