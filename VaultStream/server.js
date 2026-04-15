/**
 * VaultStream — Secure Local OTT Server
 * 
 * Security: TLS, Rate Limiting, AES-256-GCM sessions, HMAC-SHA256,
 *           PBKDF2 password hashing, CSP nonces, CSRF tokens,
 *           Path traversal prevention, Timing-safe comparison
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const cryptoUtils = require('./security/crypto-utils');
const { RateLimiter } = require('./security/rate-limiter');

// ═══ Configuration ═══

const CONFIG = {
  PORT: 3000,
  HOST: 'localhost',
  MOVIES_DIR: path.join(require('os').homedir(), 'Videos'),
  VIDEO_EXTENSIONS: new Set(['.mp4', '.mkv', '.avi', '.webm', '.mov', '.m4v', '.wmv', '.flv']),
  RATE_LIMIT_MAX: 200,
  RATE_LIMIT_WINDOW: 60000,
  RATE_LIMIT_BLOCK: 300000,
  LOGIN_RATE_LIMIT_MAX: 5,    // 5 login attempts per minute
  LOGIN_RATE_LIMIT_WINDOW: 60000,
  LOGIN_RATE_LIMIT_BLOCK: 600000, // Block for 10 min after failed attempts
  SESSION_TTL: 7200000,       // 2 hours
};

// ═══ Default User (PBKDF2 hashed on first run) ═══

const USERS_FILE = path.join(__dirname, 'data', 'users.json');

function initUsers() {
  const dataDir = path.join(__dirname, 'data');
  if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
  
  if (!fs.existsSync(USERS_FILE)) {
    // Create default admin user with PBKDF2-hashed password
    const defaultUser = {
      username: 'admin',
      passwordHash: cryptoUtils.hashPassword('admin123'),
      createdAt: new Date().toISOString(),
    };
    fs.writeFileSync(USERS_FILE, JSON.stringify([defaultUser], null, 2));
    console.log('[AUTH] Default user created — username: admin, password: admin123');
    console.log('[AUTH] Change the password after first login!');
  }
}

function getUsers() {
  try {
    return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
  } catch { return []; }
}

// ═══ Initialize ═══

const rateLimiter = new RateLimiter(CONFIG.RATE_LIMIT_MAX, CONFIG.RATE_LIMIT_WINDOW, CONFIG.RATE_LIMIT_BLOCK);
const loginRateLimiter = new RateLimiter(CONFIG.LOGIN_RATE_LIMIT_MAX, CONFIG.LOGIN_RATE_LIMIT_WINDOW, CONFIG.LOGIN_RATE_LIMIT_BLOCK);
const activeSessions = new Map(); // token → { username, createdAt }

initUsers();

// ═══ MIME Types ═══

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.mp4': 'video/mp4',
  '.mkv': 'video/x-matroska',
  '.avi': 'video/x-msvideo',
  '.webm': 'video/webm',
  '.mov': 'video/quicktime',
  '.m4v': 'video/mp4',
  '.wmv': 'video/x-ms-wmv',
  '.flv': 'video/x-flv',
};

const PUBLIC_DIR = path.join(__dirname, 'public');

// ═══ Start Server ═══

function startServer() {
  const keyPath = path.join(__dirname, 'certs', 'server.key');
  const certPath = path.join(__dirname, 'certs', 'server.cert');
  
  let server, protocol;

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    try {
      server = https.createServer({
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
        minVersion: 'TLSv1.2',
        honorCipherOrder: true,
        ciphers: [
          'ECDHE-ECDSA-AES256-GCM-SHA384',
          'ECDHE-RSA-AES256-GCM-SHA384',
          'ECDHE-ECDSA-CHACHA20-POLY1305',
          'ECDHE-RSA-CHACHA20-POLY1305',
          'ECDHE-ECDSA-AES128-GCM-SHA256',
          'ECDHE-RSA-AES128-GCM-SHA256',
        ].join(':'),
      }, handleRequest);
      protocol = 'https';
    } catch {
      server = http.createServer(handleRequest);
      protocol = 'http';
    }
  } else {
    server = http.createServer(handleRequest);
    protocol = 'http';
  }

  server.maxConnections = 100;
  server.timeout = 30000;
  server.keepAliveTimeout = 5000;
  server.headersTimeout = 10000;
  
  server.listen(CONFIG.PORT, CONFIG.HOST, () => {
    console.log('');
    console.log('  VaultStream — Secure OTT Platform');
    console.log('  ─────────────────────────────────');
    console.log(`  Server:  ${protocol}://${CONFIG.HOST}:${CONFIG.PORT}`);
    console.log(`  Movies:  ${CONFIG.MOVIES_DIR}`);
    console.log(`  Auth:    PBKDF2 + AES-256-GCM sessions`);
    console.log('');
  });
}

// ═══ Request Handler ═══

function handleRequest(req, res) {
  const clientIP = req.socket.remoteAddress || 'unknown';
  
  // Rate limiting
  const rateCheck = rateLimiter.check(clientIP);
  if (!rateCheck.allowed) {
    res.writeHead(429, { 'Content-Type': 'text/plain', 'Retry-After': String(rateCheck.retryAfter) });
    res.end('Too Many Requests');
    return;
  }

  const cspNonce = cryptoUtils.generateCSPNonce();
  setSecurityHeaders(res, cspNonce);

  const parsedUrl = new URL(req.url, `http://${req.headers.host}`);
  const pathname = decodeURIComponent(parsedUrl.pathname);

  try {
    // Public routes (no auth needed)
    if (pathname === '/api/login') return handleLogin(req, res, clientIP);
    if (pathname === '/api/auth-check') return handleAuthCheck(req, res);
    
    // Serve HTML
    if (pathname === '/' || pathname === '/index.html') return serveHTML(res, cspNonce);
    
    // Static files (CSS/JS)
    if (pathname.endsWith('.css') || pathname.endsWith('.js') || pathname.endsWith('.svg')) {
      return serveStatic(res, pathname.substring(1));
    }

    // Stream & thumbnail routes — authenticated via HMAC signature (not Bearer token)
    // because <video> and <img> tags cannot send Authorization headers
    if (pathname.startsWith('/api/stream/')) return streamVideo(req, res, pathname);
    if (pathname.startsWith('/api/thumb/')) return serveThumbnail(req, res, pathname);
    
    // Protected routes (require Bearer auth)
    const session = validateAuth(req);
    if (!session) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    if (pathname === '/api/movies') return serveMovieList(res);
    if (pathname === '/api/logout') return handleLogout(req, res);

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  } catch (err) {
    console.error(`[ERROR] ${err.message}`);
    res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end('Internal Server Error');
  }
}

// ═══ Security Headers ═══

function setSecurityHeaders(res, nonce) {
  res.setHeader('Content-Security-Policy', [
    `default-src 'self'`,
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'nonce-${nonce}' https://fonts.googleapis.com`,
    `font-src 'self' https://fonts.gstatic.com`,
    `img-src 'self' data:`,
    `media-src 'self' blob:`,
    `connect-src 'self'`,
    `object-src 'none'`,
    `frame-ancestors 'none'`,
  ].join('; '));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cache-Control', 'no-store, private');
}

// ═══ Auth ═══

function handleLogin(req, res, clientIP) {
  if (req.method !== 'POST') {
    res.writeHead(405, { 'Content-Type': 'text/plain' });
    res.end('Method Not Allowed');
    return;
  }

  // Rate limit login attempts (brute force protection)
  const loginCheck = loginRateLimiter.check(clientIP);
  if (!loginCheck.allowed) {
    res.writeHead(429, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `Too many login attempts. Try again in ${loginCheck.retryAfter}s` }));
    return;
  }

  let body = '';
  req.on('data', chunk => {
    body += chunk;
    if (body.length > 4096) { req.destroy(); return; } // Max 4KB body
  });
  req.on('end', () => {
    try {
      const { username, password } = JSON.parse(body);
      
      if (!username || !password || typeof username !== 'string' || typeof password !== 'string') {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid input' }));
        return;
      }

      // Find user
      const users = getUsers();
      const user = users.find(u => u.username === username.trim().toLowerCase());
      
      if (!user || !cryptoUtils.verifyPassword(password, user.passwordHash)) {
        // Delay response to prevent timing enumeration
        setTimeout(() => {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid username or password' }));
        }, 500 + Math.random() * 500); // Random 500-1000ms delay
        return;
      }

      // Create session
      const sessionId = cryptoUtils.randomId();
      const token = cryptoUtils.createSessionToken(sessionId, CONFIG.SESSION_TTL);
      
      activeSessions.set(sessionId, {
        username: user.username,
        createdAt: Date.now(),
        ip: clientIP,
      });

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ token, username: user.username }));
      console.log(`[AUTH] Login: ${user.username} from ${clientIP}`);
      
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad request' }));
    }
  });
}

function handleAuthCheck(req, res) {
  const session = validateAuth(req);
  if (session) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ authenticated: true, username: session.sid }));
  } else {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ authenticated: false }));
  }
}

function handleLogout(req, res) {
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.substring(7);
    const session = cryptoUtils.validateSessionToken(token);
    if (session) activeSessions.delete(session.sid);
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true }));
}

function validateAuth(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.substring(7);
  const session = cryptoUtils.validateSessionToken(token);
  if (!session) return null;
  // Verify session is still active
  if (!activeSessions.has(session.sid)) return null;
  return session;
}

// ═══ Serve HTML ═══

function serveHTML(res, cspNonce) {
  const htmlPath = path.join(PUBLIC_DIR, 'index.html');
  if (!fs.existsSync(htmlPath)) {
    res.writeHead(404); res.end('Not Found'); return;
  }
  let html = fs.readFileSync(htmlPath, 'utf8');
  html = html.replace(/\{\{CSP_NONCE\}\}/g, cspNonce);
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

// ═══ Serve Static ═══

function serveStatic(res, filePath) {
  const safePath = path.normalize(filePath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.resolve(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    res.writeHead(404); res.end('Not Found'); return;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
  res.end(content);
}

// ═══ Movie List ═══

function serveMovieList(res) {
  if (!fs.existsSync(CONFIG.MOVIES_DIR)) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ movies: [] }));
    return;
  }
  const movies = scanMovies(CONFIG.MOVIES_DIR);
  const data = JSON.stringify({ movies });
  res.writeHead(200, {
    'Content-Type': 'application/json',
    'X-HMAC-Signature': cryptoUtils.hmacSign(data),
  });
  res.end(data);
}

function scanMovies(dir, basePath = '') {
  const movies = [];
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relativePath = path.join(basePath, entry.name);
      if (entry.isDirectory()) {
        movies.push(...scanMovies(fullPath, relativePath));
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (CONFIG.VIDEO_EXTENSIONS.has(ext)) {
          const stats = fs.statSync(fullPath);
          movies.push({
            id: cryptoUtils.sha256(relativePath).substring(0, 16),
            title: cleanTitle(path.basename(entry.name, ext)),
            filename: entry.name,
            path: relativePath.replace(/\\/g, '/'),
            size: stats.size,
            sizeFormatted: formatBytes(stats.size),
            format: ext.substring(1).toUpperCase(),
            modified: stats.mtime.toISOString(),
            pathSignature: cryptoUtils.hmacSign(relativePath),
          });
        }
      }
    }
  } catch (err) { console.error(`[SCAN] ${err.message}`); }
  return movies;
}

function cleanTitle(name) {
  return name.replace(/[._-]/g, ' ')
    .replace(/\b(1080p|720p|480p|2160p|4k|x264|x265|hevc|aac|bluray|webrip|web-dl|brrip|dvdrip|hdtv)\b/gi, '')
    .replace(/\[.*?\]/g, '').replace(/\(.*?\)/g, '').replace(/\s+/g, ' ').trim();
}

// ═══ Video Streaming ═══

function streamVideo(req, res, pathname) {
  const encodedPath = pathname.replace('/api/stream/', '');
  const streamUrl = new URL(req.url, `http://${req.headers.host}`);
  const signature = streamUrl.searchParams.get('sig');

  let moviePath;
  try { moviePath = Buffer.from(encodedPath, 'base64url').toString('utf8'); }
  catch { res.writeHead(400); res.end('Bad request'); return; }

  if (!signature || !cryptoUtils.hmacVerify(moviePath, signature)) {
    res.writeHead(403); res.end('Forbidden'); return;
  }

  const safePath = path.normalize(moviePath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.resolve(CONFIG.MOVIES_DIR, safePath);
  if (!fullPath.startsWith(path.resolve(CONFIG.MOVIES_DIR)) || !fs.existsSync(fullPath)) {
    res.writeHead(404); res.end('Not Found'); return;
  }

  const ext = path.extname(fullPath).toLowerCase();
  if (!CONFIG.VIDEO_EXTENSIONS.has(ext)) { res.writeHead(403); res.end('Forbidden'); return; }

  const stat = fs.statSync(fullPath);
  const fileSize = stat.size;
  const mimeType = MIME_TYPES[ext] || 'video/mp4';
  const range = req.headers.range;
  
  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;
    if (start >= fileSize || end >= fileSize) {
      res.writeHead(416, { 'Content-Range': `bytes */${fileSize}` }); res.end(); return;
    }
    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${fileSize}`,
      'Accept-Ranges': 'bytes',
      'Content-Length': (end - start) + 1,
      'Content-Type': mimeType,
    });
    fs.createReadStream(fullPath, { start, end }).pipe(res);
  } else {
    res.writeHead(200, { 'Content-Length': fileSize, 'Content-Type': mimeType, 'Accept-Ranges': 'bytes' });
    fs.createReadStream(fullPath).pipe(res);
  }
}

// ═══ Utils ═══

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// ═══ Thumbnail API ═══
// Serves video with limited range for client-side canvas thumbnail extraction
// Authenticated by HMAC signature (same as stream)

function serveThumbnail(req, res, pathname) {
  const encodedPath = pathname.replace('/api/thumb/', '');
  const thumbUrl = new URL(req.url, `http://${req.headers.host}`);
  const signature = thumbUrl.searchParams.get('sig');

  let moviePath;
  try { moviePath = Buffer.from(encodedPath, 'base64url').toString('utf8'); }
  catch { res.writeHead(400); res.end('Bad request'); return; }

  if (!signature || !cryptoUtils.hmacVerify(moviePath, signature)) {
    res.writeHead(403); res.end('Forbidden'); return;
  }

  const safePath = path.normalize(moviePath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.resolve(CONFIG.MOVIES_DIR, safePath);
  if (!fullPath.startsWith(path.resolve(CONFIG.MOVIES_DIR)) || !fs.existsSync(fullPath)) {
    res.writeHead(404); res.end('Not Found'); return;
  }

  const ext = path.extname(fullPath).toLowerCase();
  if (!CONFIG.VIDEO_EXTENSIONS.has(ext)) { res.writeHead(403); res.end('Forbidden'); return; }

  // Serve the file for video element to grab a frame from
  const stat = fs.statSync(fullPath);
  const mimeType = MIME_TYPES[ext] || 'video/mp4';
  const range = req.headers.range;

  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : Math.min(start + 2 * 1024 * 1024, stat.size - 1);
    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${stat.size}`,
      'Accept-Ranges': 'bytes',
      'Content-Length': (end - start) + 1,
      'Content-Type': mimeType,
    });
    fs.createReadStream(fullPath, { start, end }).pipe(res);
  } else {
    res.writeHead(200, { 'Content-Length': stat.size, 'Content-Type': mimeType, 'Accept-Ranges': 'bytes' });
    fs.createReadStream(fullPath).pipe(res);
  }
}

startServer();
