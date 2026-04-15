/**
 * VaultStream — Rate Limiter (DDoS Protection)
 * 
 * Implements a sliding window rate limiter to prevent:
 * - DDoS attacks (overwhelming the server with requests)
 * - Brute force attacks
 * - Resource exhaustion
 * 
 * Algorithm: Sliding Window Counter
 * - Tracks requests per IP in time windows
 * - Blocks IPs that exceed the threshold
 * - Auto-cleans expired entries
 */

class RateLimiter {
  /**
   * @param {number} maxRequests - Max requests per window
   * @param {number} windowMs - Window size in milliseconds
   * @param {number} blockDurationMs - How long to block after exceeding limit
   */
  constructor(maxRequests = 100, windowMs = 60000, blockDurationMs = 300000) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.blockDurationMs = blockDurationMs;
    this.requests = new Map();   // IP → [timestamps]
    this.blocked = new Map();    // IP → unblock time
    
    // Clean up every 60 seconds
    this.cleanupInterval = setInterval(() => this.cleanup(), 60000);
  }

  /**
   * Check if a request from an IP is allowed
   * @param {string} ip - Client IP address
   * @returns {{ allowed: boolean, remaining: number, retryAfter?: number }}
   */
  check(ip) {
    const now = Date.now();

    // Check if IP is blocked
    const blockedUntil = this.blocked.get(ip);
    if (blockedUntil && now < blockedUntil) {
      const retryAfter = Math.ceil((blockedUntil - now) / 1000);
      return { allowed: false, remaining: 0, retryAfter };
    } else if (blockedUntil) {
      this.blocked.delete(ip);
    }

    // Get request timestamps for this IP
    let timestamps = this.requests.get(ip) || [];

    // Remove timestamps outside the window
    const windowStart = now - this.windowMs;
    timestamps = timestamps.filter(t => t > windowStart);

    // Check if limit exceeded
    if (timestamps.length >= this.maxRequests) {
      // Block this IP
      this.blocked.set(ip, now + this.blockDurationMs);
      this.requests.delete(ip);
      const retryAfter = Math.ceil(this.blockDurationMs / 1000);
      console.warn(`[RATE-LIMIT] Blocked IP: ${ip} for ${retryAfter}s (exceeded ${this.maxRequests} req/${this.windowMs}ms)`);
      return { allowed: false, remaining: 0, retryAfter };
    }

    // Record this request
    timestamps.push(now);
    this.requests.set(ip, timestamps);

    return {
      allowed: true,
      remaining: this.maxRequests - timestamps.length,
    };
  }

  /**
   * Clean up expired entries to prevent memory leaks
   */
  cleanup() {
    const now = Date.now();
    const windowStart = now - this.windowMs;

    // Clean request timestamps
    for (const [ip, timestamps] of this.requests) {
      const valid = timestamps.filter(t => t > windowStart);
      if (valid.length === 0) {
        this.requests.delete(ip);
      } else {
        this.requests.set(ip, valid);
      }
    }

    // Clean expired blocks
    for (const [ip, blockedUntil] of this.blocked) {
      if (now >= blockedUntil) {
        this.blocked.delete(ip);
      }
    }
  }

  /**
   * Get stats for monitoring
   */
  getStats() {
    return {
      trackedIPs: this.requests.size,
      blockedIPs: this.blocked.size,
    };
  }

  destroy() {
    clearInterval(this.cleanupInterval);
  }
}

module.exports = { RateLimiter };
