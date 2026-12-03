// insane chat server: HTTP for the static client + WebSocket for real-time chat,
// accounts with passwords, admin roles, bans, slowmode and account-age gates.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const { WebSocketServer } = require('ws');

const scrypt = promisify(crypto.scrypt);

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_FILE = path.join(__dirname, 'data.json');

const MAX_HISTORY = 200;       // messages kept per channel
const MAX_MESSAGE_LEN = 2000;
const MAX_CHANNELS = 30;
const MAX_SLOWMODE_SECONDS = 6 * 60 * 60;
const MAX_MIN_AGE_MINUTES = 365 * 24 * 60;
const MSG_RATE = { count: 6, windowMs: 5000 }; // anti-spam for everyone, staff included

// ---------- persistence (a JSON file; swap for a database when you outgrow it) ----------
let state = {};
try {
  state = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
} catch {
  /* first run */
}
state.channels ||= { general: [], random: [] };
state.settings ||= {};   // { channel: { slowmode: seconds, minAgeMinutes } }
state.users ||= {};      // { lowercaseName: { name, salt, hash, createdAt, role, sessions[], ban } }

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DATA_FILE + '.tmp';
    fs.writeFile(tmp, JSON.stringify(state), { mode: 0o600 }, (err) => {
      if (err) return console.error('Could not save data:', err.message);
      fs.rename(tmp, DATA_FILE, (e) => e && console.error('Could not save data:', e.message));
    });
  }, 400);
}

// ---------- helpers ----------
const keyOf = (name) => String(name).toLowerCase();
const isStaff = (u) => u.role === 'owner' || u.role === 'admin';
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function cleanUsername(raw) {
  const n = String(raw || '').trim();
  return /^[A-Za-z0-9_-]{3,20}$/.test(n) ? n : null;
}
function cleanChannel(raw) {
  const n = String(raw || '').trim().toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9-]/g, '').slice(0, 24);
  return n.length >= 2 ? n : null;
}
function getSettings(channel) {
  return { slowmode: 0, minAgeMinutes: 0, ...(state.settings[channel] || {}) };
}
// Owners can moderate anyone but themselves; admins can moderate regular users only.
function canModerate(actor, target) {
  if (actor.name === target.name) return false;
  if (actor.role === 'owner') return target.role !== 'owner';
  if (actor.role === 'admin') return target.role === 'user';
  return false;
}

function makeLimiter(limit, windowMs) {
  const hits = new Map();
  const check = (ip) => {
    const now = Date.now();
    let h = hits.get(ip);
    if (!h || now > h.reset) hits.set(ip, (h = { count: 0, reset: now + windowMs }));
    return ++h.count > limit;
  };
  check.prune = () => {
    const now = Date.now();
    for (const [ip, h] of hits) if (now > h.reset) hits.delete(ip);
  };
  return check;
}
const loginLimited = makeLimiter(20, 10 * 60 * 1000);
const registerLimited = makeLimiter(10, 60 * 60 * 1000);

const DUMMY_SALT = crypto.randomBytes(16); // keeps login timing the same for unknown usernames

// ---------- static file server ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };
const CSP =
  "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'";

const server = http.createServer((req, res) => {
  let urlPath;
  try {
    urlPath = decodeURIComponent(req.url.split('?')[0]);
  } catch {
    res.writeHead(400);
    return res.end('Bad request');
  }
  const file = path.normalize(path.join(PUBLIC_DIR, urlPath === '/' ? 'index.html' : urlPath));
  if (!file.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404);
      return res.end('Not found');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Content-Security-Policy': CSP,
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(data);
  });
});

// ---------- websocket layer ----------
const wss = new WebSocketServer({ server, maxPayload: 16 * 1024 });
const clients = new Map();      // ws -> { key }
const msgTimes = new Map();     // userKey -> recent send timestamps (anti-spam)
const lastSent = new Map();     // "userKey|channel" -> last send time (slowmode)

const send = (ws, obj) => ws.readyState === 1 && ws.send(JSON.stringify(obj));
const broadcast = (obj, except = null) => {
  const data = JSON.stringify(obj);
  for (const ws of clients.keys()) if (ws !== except && ws.readyState === 1) ws.send(data);
};
const userOf = (ws) => {
  const c = clients.get(ws);
  return c && state.users[c.key];
};

function onlineUsers() {
  const seen = new Map();
  for (const c of clients.values()) {
    const u = state.users[c.key];
    if (u) seen.set(u.name, { name: u.name, role: u.role });
  }
  return [...seen.values()];
}
const broadcastPresence = () => broadcast({ type: 'presence', users: onlineUsers() });

function adminUsersPayload() {
  const online = new Set(onlineUsers().map((u) => u.name));
  return {
    type: 'admin_users',
    users: Object.values(state.users)
      .sort((a, b) => a.createdAt - b.createdAt)
      .map((u) => ({
        name: u.name,
        role: u.role,
        createdAt: u.createdAt,
        online: online.has(u.name),
        ban: u.ban ? { by: u.ban.by, reason: u.ban.reason } : null,
      })),
  };
}
function pushAdminUsers() {
  const payload = adminUsersPayload();
  for (const ws of clients.keys()) {
    const u = userOf(ws);
    if (u && isStaff(u)) send(ws, payload);
  }
}

// Sends a final message to every socket of one account, then closes them.
function disconnectUser(key, payload) {
  for (const [ws, c] of [...clients]) {
    if (c.key !== key) continue;
    send(ws, payload);
    clients.delete(ws);
    ws.close();
  }
}

function startSession(ws, user, token) {
  clients.set(ws, { key: keyOf(user.name) });
  if (token) send(ws, { type: 'auth', token });
  send(ws, {
    type: 'init',
    you: { name: user.name, role: user.role, createdAt: user.createdAt },
    now: Date.now(),
    channels: state.channels,
    settings: state.settings,
    users: onlineUsers(),
  });
  broadcastPresence();
}

async function handleAuth(ws, ip, msg) {
  if (clients.has(ws)) return;
  const fail = (message) => send(ws, { type: 'auth_error', message });

  if (msg.type === 'resume') {
    const h = sha(String(msg.token || ''));
    const user = Object.values(state.users).find((u) => u.sessions.includes(h));
    if (!user) return fail('Your session expired. Log in again.');
    if (user.ban) return fail(`This account is banned. Reason: ${user.ban.reason}`);
    return startSession(ws, user, null);
  }

  const password = String(msg.password || '');

  if (msg.type === 'register') {
    const username = cleanUsername(msg.username);
    if (!username) return fail('Usernames are 3 to 20 letters, numbers, _ or -.');
    if (password.length < 8 || password.length > 128) return fail('Passwords need 8 to 128 characters.');
    if (registerLimited(ip)) return fail('Too many new accounts from this network. Try again later.');
    const salt = crypto.randomBytes(16);
    const derived = await scrypt(password, salt, 64);
    const key = keyOf(username);
    if (state.users[key]) return fail('That username is taken.');
    const first = Object.keys(state.users).length === 0; // the first account owns the server
    const user = (state.users[key] = {
      name: username,
      salt: salt.toString('hex'),
      hash: derived.toString('hex'),
      createdAt: Date.now(),
      role: first ? 'owner' : 'user',
      sessions: [],
      ban: null,
    });
    const token = crypto.randomBytes(32).toString('hex');
    user.sessions.push(sha(token));
    save();
    startSession(ws, user, token);
    pushAdminUsers();
    return;
  }

  if (msg.type === 'login') {
    if (loginLimited(ip)) return fail('Too many attempts. Try again in a few minutes.');
    const user = state.users[keyOf(msg.username || '')];
    const derived = await scrypt(password.slice(0, 128), user ? Buffer.from(user.salt, 'hex') : DUMMY_SALT, 64);
    if (!user || !crypto.timingSafeEqual(derived, Buffer.from(user.hash, 'hex'))) {
      return fail('Wrong username or password.');
    }
    if (user.ban) return fail(`This account is banned. Reason: ${user.ban.reason}`);
    const token = crypto.randomBytes(32).toString('hex');
    user.sessions.push(sha(token));
    if (user.sessions.length > 10) user.sessions.shift();
    save();
    startSession(ws, user, token);
  }
}

wss.on('connection', (ws, req) => {
  const ip = req.socket.remoteAddress || 'unknown';
  ws.isAlive = true;
  ws.on('pong', () => (ws.isAlive = true));
  send(ws, { type: 'hello', firstRun: Object.keys(state.users).length === 0 });

  ws.on('message', async (raw) => {
    try {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        return;
      }
      if (!msg || typeof msg.type !== 'string') return;

      if (['login', 'register', 'resume'].includes(msg.type)) return await handleAuth(ws, ip, msg);

      const user = userOf(ws);
      if (!user) return; // everything below needs a logged-in account
      const err = (message, extra = {}) => send(ws, { type: 'error', message, ...extra });
      const staff = isStaff(user);

      switch (msg.type) {
        case 'logout': {
          const h = sha(String(msg.token || ''));
          user.sessions = user.sessions.filter((s) => s !== h);
          clients.delete(ws);
          save();
          broadcastPresence();
          break;
        }

        case 'message': {
          const text = String(msg.text || '').trim().slice(0, MAX_MESSAGE_LEN);
          const channel = state.channels[msg.channel];
          if (!text || !channel) return;
          const key = keyOf(user.name);
          const now = Date.now();

          const recent = (msgTimes.get(key) || []).filter((t) => now - t < MSG_RATE.windowMs);
          if (recent.length >= MSG_RATE.count) return err('Slow down a little.');

          if (!staff) {
            const s = getSettings(msg.channel);
            const age = now - user.createdAt;
            if (s.minAgeMinutes && age < s.minAgeMinutes * 60000) {
              return err('Your account is too new to chat in this channel.', {
                code: 'too_new',
                retryMs: s.minAgeMinutes * 60000 - age,
              });
            }
            const slowKey = `${key}|${msg.channel}`;
            const wait = (lastSent.get(slowKey) || 0) + s.slowmode * 1000 - now;
            if (s.slowmode && wait > 0) {
              return err('Slowmode is on in this channel.', { code: 'slowmode', channel: msg.channel, retryMs: wait });
            }
            lastSent.set(slowKey, now);
          }

          recent.push(now);
          msgTimes.set(key, recent);
          const message = {
            id: now.toString(36) + crypto.randomBytes(3).toString('hex'),
            author: user.name,
            role: user.role,
            text,
            ts: now,
          };
          channel.push(message);
          if (channel.length > MAX_HISTORY) channel.shift();
          save();
          broadcast({ type: 'message', channel: msg.channel, message });
          break;
        }

        case 'typing':
          if (state.channels[msg.channel]) broadcast({ type: 'typing', channel: msg.channel, user: user.name }, ws);
          break;

        // ----- staff only below -----
        case 'create_channel': {
          if (!staff) return err('Only admins can create channels.');
          const name = cleanChannel(msg.name);
          if (!name) return err('Channel names need 2+ letters or numbers.');
          if (state.channels[name]) return err(`#${name} already exists.`);
          if (Object.keys(state.channels).length >= MAX_CHANNELS) return err('Channel limit reached.');
          state.channels[name] = [];
          save();
          broadcast({ type: 'channel_created', name, by: user.name });
          break;
        }

        case 'set_channel': {
          if (!staff) return err('Only admins can change channel settings.');
          if (!state.channels[msg.channel]) return;
          const slowmode = Math.min(Math.max(parseInt(msg.slowmode, 10) || 0, 0), MAX_SLOWMODE_SECONDS);
          const minAgeMinutes = Math.min(Math.max(parseInt(msg.minAgeMinutes, 10) || 0, 0), MAX_MIN_AGE_MINUTES);
          state.settings[msg.channel] = { slowmode, minAgeMinutes };
          save();
          broadcast({ type: 'channel_settings', channel: msg.channel, settings: { slowmode, minAgeMinutes } });
          break;
        }

        case 'delete_message': {
          if (!staff) return err('Only admins can delete messages.');
          const list = state.channels[msg.channel];
          const i = list ? list.findIndex((m) => m.id === msg.id) : -1;
          if (i === -1) return;
          list.splice(i, 1);
          save();
          broadcast({ type: 'message_deleted', channel: msg.channel, id: msg.id });
          break;
        }

        case 'admin_users':
          if (staff) send(ws, adminUsersPayload());
          break;

        case 'ban':
        case 'unban':
        case 'kick':
        case 'set_role': {
          if (!staff) return err('Only admins can do that.');
          const target = state.users[keyOf(msg.target || '')];
          if (!target) return err('Account not found.');

          if (msg.type === 'set_role') {
            if (user.role !== 'owner') return err('Only the owner can change admin roles.');
            if (target.role === 'owner' || target.name === user.name) return err('That role cannot be changed.');
            if (!['admin', 'user'].includes(msg.role)) return;
            target.role = msg.role;
            for (const [s, c] of clients) if (c.key === keyOf(target.name)) send(s, { type: 'role_changed', role: target.role });
          } else {
            if (!canModerate(user, target)) return err('You cannot moderate that account.');
            if (msg.type === 'ban') {
              target.ban = {
                by: user.name,
                reason: String(msg.reason || '').trim().slice(0, 200) || 'No reason given',
                ts: Date.now(),
              };
              target.sessions = [];
              disconnectUser(keyOf(target.name), { type: 'banned', reason: target.ban.reason });
            } else if (msg.type === 'unban') {
              target.ban = null;
            } else {
              target.sessions = [];
              disconnectUser(keyOf(target.name), { type: 'kicked' });
            }
          }
          save();
          broadcastPresence();
          pushAdminUsers();
          break;
        }
      }
    } catch (e) {
      console.error('Handler error:', e);
    }
  });

  ws.on('close', () => {
    if (clients.delete(ws)) broadcastPresence();
  });
  ws.on('error', () => ws.terminate());
});

// Drop dead connections so the member list stays honest; tidy rate-limit tables.
setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
  loginLimited.prune();
  registerLimited.prune();
}, 30000);

server.listen(PORT, () => console.log(`insane chat running at http://localhost:${PORT}`));
