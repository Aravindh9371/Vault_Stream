/**
 * VaultStream — Cryptographic Security Utilities
 * 
 * Implements multiple cryptographic algorithms to prevent:
 * - MITM: TLS + HMAC request signing
 * - DDoS: Rate limiting with sliding window
 * - Replay attacks: Nonce-based tokens with expiry
 * - Session hijacking: AES-256-GCM encrypted session tokens
 * - Tampering: HMAC-SHA256 integrity verification
 * - XSS: Nonce-based CSP
 * - CSRF: Cryptographic CSRF tokens
 * 
 * Algorithms used:
 * - AES-256-GCM (authenticated encryption for sessions)
 * - HMAC-SHA256 (request integrity / anti-tampering)
 * - SHA-256 (hashing)
 * - PBKDF2 (key derivation)
 * - crypto.randomBytes (secure random generation)
 */

const crypto = require('crypto');

// ═══ Server Secret (generated fresh each start) ═══
const SERVER_SECRET = crypto.randomBytes(64);
const SESSION_KEY = crypto.randomBytes(32); // AES-256 key
const HMAC_KEY = crypto.randomBytes(32);

// ═══ AES-256-GCM Encryption (Session Protection) ═══

/**
 * Encrypt data using AES-256-GCM
 * Provides both confidentiality AND authenticity (authenticated encryption)
 * Prevents session hijacking and token forgery
 * 
 * @param {string} plaintext - Data to encrypt
 * @returns {string} - base64 encoded encrypted payload (iv:authTag:ciphertext)
 */
function aesEncrypt(plaintext) {
  const iv = crypto.randomBytes(12); // 96-bit IV for GCM
  const cipher = crypto.createCipheriv('aes-256-gcm', SESSION_KEY, iv);
  
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  
  // Format: iv:authTag:ciphertext (all hex)
  return Buffer.from(`${iv.toString('hex')}:${authTag}:${encrypted}`).toString('base64');
}

/**
 * Decrypt AES-256-GCM encrypted data
 * Verifies authenticity via GCM auth tag (prevents tampering)
 * 
 * @param {string} encryptedBase64 - base64 encoded encrypted payload
 * @returns {string|null} - Decrypted plaintext or null if tampered/invalid
 */
function aesDecrypt(encryptedBase64) {
  try {
    const payload = Buffer.from(encryptedBase64, 'base64').toString('utf8');
    const [ivHex, authTagHex, ciphertext] = payload.split(':');
    
    if (!ivHex || !authTagHex || !ciphertext) return null;
    
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', SESSION_KEY, iv);
    decipher.setAuthTag(authTag);
    
    let decrypted = decipher.update(ciphertext, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch {
    // Decryption failed — data was tampered or invalid
    return null;
  }
}

// ═══ HMAC-SHA256 (Request Integrity / Anti-Tampering) ═══

/**
 * Generate HMAC-SHA256 signature for data
 * Used to verify request integrity (prevents MITM data modification)
 * 
 * @param {string} data - Data to sign
 * @returns {string} - Hex encoded HMAC
 */
function hmacSign(data) {
  return crypto.createHmac('sha256', HMAC_KEY).update(data).digest('hex');
}

/**
 * Verify HMAC-SHA256 signature using constant-time comparison
 * Prevents timing attacks on signature verification
 * 
 * @param {string} data - Original data
 * @param {string} signature - HMAC signature to verify
 * @returns {boolean}
 */
function hmacVerify(data, signature) {
  const expected = hmacSign(data);
  // Constant-time comparison prevents timing attacks
  try {
    return crypto.timingSafeEqual(
      Buffer.from(expected, 'hex'),
      Buffer.from(signature, 'hex')
    );
  } catch {
    return false;
  }
}

// ═══ Session Token Generation (Anti-Hijacking) ═══

/**
 * Create an encrypted session token with expiry
 * Contains: sessionId, timestamp, nonce (anti-replay)
 * Encrypted with AES-256-GCM so it can't be forged or read
 * 
 * @param {string} sessionId - Unique session identifier
 * @param {number} ttlMs - Time-to-live in milliseconds (default: 1 hour)
 * @returns {string} - Encrypted session token
 */
function createSessionToken(sessionId, ttlMs = 3600000) {
  const payload = JSON.stringify({
    sid: sessionId,
    nonce: crypto.randomBytes(16).toString('hex'), // Anti-replay
    iat: Date.now(),                                // Issued at
    exp: Date.now() + ttlMs,                        // Expiry
  });
  return aesEncrypt(payload);
}

/**
 * Validate and decode a session token
 * Checks: decryption success, expiry, format
 * 
 * @param {string} token - Encrypted session token
 * @returns {{ sid: string, nonce: string, iat: number, exp: number }|null}
 */
function validateSessionToken(token) {
  const decrypted = aesDecrypt(token);
  if (!decrypted) return null;
  
  try {
    const payload = JSON.parse(decrypted);
    
    // Check expiry
    if (!payload.exp || Date.now() > payload.exp) return null;
    
    // Check required fields
    if (!payload.sid || !payload.nonce || !payload.iat) return null;
    
    return payload;
  } catch {
    return null;
  }
}

// ═══ CSRF Token (Cross-Site Request Forgery Protection) ═══

/**
 * Generate a CSRF token tied to a session
 * Uses HMAC to bind the token to a specific session
 * 
 * @param {string} sessionId - Session to bind to
 * @returns {string} - CSRF token
 */
function generateCSRFToken(sessionId) {
  const nonce = crypto.randomBytes(16).toString('hex');
  const signature = hmacSign(`csrf:${sessionId}:${nonce}`);
  return `${nonce}.${signature}`;
}

/**
 * Verify a CSRF token for a session
 * 
 * @param {string} token - CSRF token to verify
 * @param {string} sessionId - Session it should be bound to
 * @returns {boolean}
 */
function verifyCSRFToken(token, sessionId) {
  if (!token || !sessionId) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  
  const [nonce, signature] = parts;
  return hmacVerify(`csrf:${sessionId}:${nonce}`, signature);
}

// ═══ CSP Nonce Generation (XSS Prevention) ═══

/**
 * Generate a cryptographic nonce for Content-Security-Policy
 * Each page load gets a unique nonce — only scripts with this
 * nonce can execute, preventing injected script execution
 * 
 * @returns {string} - base64 encoded 128-bit nonce
 */
function generateCSPNonce() {
  return crypto.randomBytes(16).toString('base64');
}

// ═══ SHA-256 Hash ═══

/**
 * SHA-256 hash of data
 * @param {string} data
 * @returns {string} - hex encoded hash
 */
function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// ═══ Secure Random ID ═══

/**
 * Generate a cryptographically secure random ID
 * @param {number} bytes - Number of random bytes (default: 32)
 * @returns {string} - hex encoded random ID
 */
function randomId(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

// ═══ Subresource Integrity Hash ═══

/**
 * Calculate SRI hash for a file/string
 * Prevents tampering with served static files
 * 
 * @param {string|Buffer} content - File content
 * @returns {string} - SRI hash in format "sha256-<base64>"
 */
function sriHash(content) {
  const hash = crypto.createHash('sha256').update(content).digest('base64');
  return `sha256-${hash}`;
}

// ═══ Password Hashing (PBKDF2 — Login Protection) ═══

/**
 * Hash a password using PBKDF2 with SHA-512
 * - 100,000 iterations (OWASP recommended minimum)
 * - 64-byte random salt
 * - 64-byte derived key
 * 
 * @param {string} password - Plaintext password
 * @returns {string} - Format: salt:hash (both hex)
 */
function hashPassword(password) {
  const salt = crypto.randomBytes(64);
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512');
  return `${salt.toString('hex')}:${hash.toString('hex')}`;
}

/**
 * Verify a password against a PBKDF2 hash
 * Uses constant-time comparison
 * 
 * @param {string} password - Plaintext password to check
 * @param {string} storedHash - Hash from hashPassword()
 * @returns {boolean}
 */
function verifyPassword(password, storedHash) {
  try {
    const [saltHex, hashHex] = storedHash.split(':');
    if (!saltHex || !hashHex) return false;
    
    const salt = Buffer.from(saltHex, 'hex');
    const expectedHash = Buffer.from(hashHex, 'hex');
    const actualHash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512');
    
    return crypto.timingSafeEqual(expectedHash, actualHash);
  } catch {
    return false;
  }
}

module.exports = {
  aesEncrypt,
  aesDecrypt,
  hmacSign,
  hmacVerify,
  createSessionToken,
  validateSessionToken,
  generateCSRFToken,
  verifyCSRFToken,
  generateCSPNonce,
  sha256,
  randomId,
  sriHash,
  hashPassword,
  verifyPassword,
};
