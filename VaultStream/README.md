# VaultStream

A security-hardened local OTT streaming platform. Scans your PC for video files and serves them through a secure web interface with cryptographic protection.

**Zero external dependencies** — built entirely on Node.js built-in modules.

---

## Quick Start

```bash
# Start the server
node server.js

# Open in browser
http://localhost:3000

# Default credentials
Username: admin
Password: admin123
```

## Enable HTTPS (TLS)

```bash
# Requires OpenSSL installed
npm run generate-certs
node server.js
# → https://localhost:3000
```

---

## Project Structure

```
VaultStream/
├── server.js               # HTTPS server with auth & security middleware
├── generate-certs.js       # TLS certificate generator (RSA-2048)
├── package.json            # Zero dependencies
├── security/
│   ├── crypto-utils.js     # Cryptographic utilities
│   └── rate-limiter.js     # DDoS protection
├── public/
│   ├── index.html          # Minimal HTML shell
│   ├── styles.css          # Dark theme
│   └── app.js              # SPA frontend
├── data/
│   └── users.json          # User credentials (PBKDF2 hashed)
└── certs/                  # TLS certificates (generated)
    ├── server.key
    └── server.cert
```

---

## Configuration

Edit `CONFIG` in `server.js`:

| Setting | Default | Description |
|---------|---------|-------------|
| `PORT` | `3000` | Server port |
| `HOST` | `localhost` | Bind address |
| `MOVIES_DIR` | `~/Videos` | Directory to scan for video files |
| `VIDEO_EXTENSIONS` | `.mp4, .mkv, .avi, .webm, .mov, .m4v, .wmv, .flv` | Recognized formats |
| `RATE_LIMIT_MAX` | `200` | Max requests per minute per IP |
| `LOGIN_RATE_LIMIT_MAX` | `5` | Max login attempts per minute per IP |
| `SESSION_TTL` | `7200000` | Session duration (2 hours) |

---

## Security Architecture

Nine layers of protection, implemented with standard cryptographic algorithms.

### Layer 1: TLS/HTTPS — MITM Prevention

Encrypts all traffic between browser and server.

- **Algorithm**: TLS 1.2+ with forward-secret cipher suites (ECDHE + AES-GCM)
- **Certificate**: RSA-2048 self-signed (see `generate-certs.js`)
- **HSTS**: `Strict-Transport-Security: max-age=31536000`

**What it stops**: An attacker sitting between your browser and server cannot read or modify any traffic.

### Layer 2: Rate Limiting — DDoS Prevention

Limits requests per IP address using a sliding window counter.

- **General**: 200 requests per 60 seconds, then blocked for 5 minutes
- **Login**: 5 attempts per 60 seconds, then blocked for 10 minutes
- **Server limits**: `maxConnections: 100`, `timeout: 30s`, `headersTimeout: 10s`

**What it stops**: Flooding the server with requests, brute-force password guessing.

### Layer 3: Authentication — PBKDF2 Password Hashing

Passwords are never stored in plaintext.

- **Algorithm**: PBKDF2 with SHA-512
- **Iterations**: 100,000 (OWASP recommended minimum)
- **Salt**: 64 random bytes per password
- **Derived key**: 64 bytes
- **Timing**: Constant-time comparison via `crypto.timingSafeEqual()`

**What it stops**: Password database leaks, rainbow table attacks, timing-based enumeration.

### Layer 4: Session Encryption — AES-256-GCM

Session tokens are encrypted with authenticated encryption.

- **Algorithm**: AES-256-GCM
- **Key**: 256-bit random (generated fresh each server start)
- **IV**: 96-bit random per token
- **Auth tag**: 128-bit (verifies token hasn't been tampered)
- **Payload**: `{sessionId, nonce, issuedAt, expiry}`

**What it stops**: Session hijacking, token forgery, session tampering.

### Layer 5: Request Integrity — HMAC-SHA256

All API responses and video stream URLs are signed.

- **Algorithm**: HMAC-SHA256 with 256-bit server key
- **Signed data**: API response body, video file paths
- **Verification**: Constant-time comparison

**What it stops**: Response tampering (MITM modifying API data), path manipulation in stream URLs.

### Layer 6: Anti-Replay Protection

Session tokens contain unique nonces and timestamps.

- **Nonce**: 128-bit cryptographic random per token
- **Timestamp**: `iat` (issued at) and `exp` (expiry)
- **Validation**: Server rejects expired tokens

**What it stops**: Capturing and replaying old valid requests.

### Layer 7: Content Security Policy — XSS Prevention

Every page load gets a unique cryptographic nonce.

- **Nonce**: 128-bit random, injected server-side into HTML
- **Policy**: `script-src 'self' 'nonce-...'` — only scripts with the correct nonce execute
- **Additional**: `object-src 'none'`, `frame-ancestors 'none'`

**What it stops**: Injected scripts, inline script injection, clickjacking.

### Layer 8: Path Traversal Prevention

Video streaming paths are locked to the configured directory.

- **Path normalization**: Strips `../` patterns
- **Root jail**: Resolved path must start with `MOVIES_DIR`
- **HMAC signing**: Each video path has a server-signed HMAC — clients can't forge paths

**What it stops**: `../../etc/passwd` style attacks, accessing files outside the videos folder.

### Layer 9: Additional Hardening

| Measure | Header/Mechanism |
|---------|-----------------|
| MIME sniffing prevention | `X-Content-Type-Options: nosniff` |
| Clickjacking prevention | `X-Frame-Options: DENY` |
| Referrer leakage | `Referrer-Policy: strict-origin-when-cross-origin` |
| Browser feature restrictions | `Permissions-Policy: camera=(), microphone=(), geolocation=()` |
| Cache prevention | `Cache-Control: no-store, private` |
| Login delay | 500-1000ms random delay on failed login (timing attack prevention) |
| Body size limit | 4KB max on login requests |
| Single instance | `maxConnections: 100` on server |

---

## Cryptographic Algorithms Summary

| Algorithm | Standard | Usage |
|-----------|----------|-------|
| AES-256-GCM | NIST SP 800-38D | Session token encryption |
| HMAC-SHA256 | RFC 2104 | Request/response integrity signing |
| PBKDF2-SHA512 | RFC 2898 / NIST SP 800-132 | Password hashing (100k iterations) |
| SHA-256 | FIPS 180-4 | File hashing, ID generation |
| RSA-2048 | PKCS#1 | TLS certificate key pair |
| TLS 1.2+ | RFC 5246 / 8446 | Transport encryption |
| ECDHE | RFC 4492 | Forward-secret key exchange |

---

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/login` | No | Authenticate with username/password |
| `GET` | `/api/auth-check` | Yes | Verify current session |
| `GET` | `/api/logout` | Yes | Invalidate session |
| `GET` | `/api/movies` | Yes | List all videos in MOVIES_DIR |
| `GET` | `/api/stream/:path?sig=` | Yes | Stream a video file (HTTP Range supported) |

---

## Supported Video Formats

MP4, MKV, AVI, WebM, MOV, M4V, WMV, FLV

---

## Default User

On first run, a default user is created:

- **Username**: `admin`
- **Password**: `admin123`
- **Stored as**: PBKDF2-SHA512 hash with 64-byte salt in `data/users.json`

Change the password by editing `data/users.json` (delete the file and restart to regenerate with a new default, or hash a new password in Node.js):

```js
const { hashPassword } = require('./security/crypto-utils');
console.log(hashPassword('your-new-password'));
```

---

## License

MIT
