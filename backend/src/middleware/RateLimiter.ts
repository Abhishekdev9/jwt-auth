/**
 * RateLimiter - Sliding window rate limiting with configurable limits
 * 
 * This class implements sliding window rate limiting with endpoint-specific
 * configuration, proper HTTP response headers, and comprehensive logging
 * integration. It provides protection against brute force attacks and
 * resource exhaustion while maintaining accurate rate calculation.
 * 
 * Requirements: 7.1, 7.2, 7.3, 7.4, 7.5
 */

import { Request, Response, NextFunction } from 'express';

export interface RateLimitResult {
  allowed: boolean;
  remainingRequests: number;
  resetTime: Date;
  retryAfter?: number; // seconds until next request allowed
  windowStart: Date;
  requestCount: number;
}

export interface RateLimitConfig {
  windowSize: number; // seconds
  maxRequests: number;
  identifier: 'ip' | 'device' | 'user' | 'composite';
  endpointType?: 'auth' | 'api' | 'challenge' | 'registration';
}

export interface EndpointRateLimitConfig {
  [endpoint: string]: RateLimitConfig;
}

export interface RateLimitEntry {
  identifier: string;
  endpoint: string;
  requests: RequestRecord[];
  windowStart: Date;
  lastRequest: Date;
}

export interface RequestRecord {
  timestamp: Date;
  ipAddress: string;
  userAgent: string;
  deviceId?: string;
  userId?: string;
}

export interface RateLimitViolation {
  identifier: string;
  endpoint: string;
  requestCount: number;
  maxRequests: number;
  windowSize: number;
  ipAddress: string;
  userAgent: string;
  deviceId?: string;
  userId?: string;
  timestamp: Date;
}

export interface RateLimiterConfig {
  // Default rate limit configurations
  defaultConfig: RateLimitConfig;
  
  // Endpoint-specific configurations
  endpointConfigs: EndpointRateLimitConfig;
  
  // Global settings
  cleanupIntervalMs?: number;
  maxStoredEntries?: number;
  enableLogging?: boolean;
  
  // Logging callback
  onRateLimitExceeded?: (violation: RateLimitViolation) => void;
  
  // Custom identifier extraction
  extractIdentifier?: (req: Request, config: RateLimitConfig) => string;
}

/**
 * RateLimiter class implementing sliding window rate limiting
 * 
 * This class provides comprehensive rate limiting functionality with
 * sliding window algorithm, endpoint-specific configuration, and
 * proper HTTP response headers for client guidance.
 */
export class RateLimiter {
  private readonly config: Required<RateLimiterConfig>;
  private readonly rateLimitStore = new Map<string, RateLimitEntry>();
  private cleanupTimer: NodeJS.Timeout | undefined;

  constructor(config: RateLimiterConfig) {
    this.config = {
      ...config,
      cleanupIntervalMs: config.cleanupIntervalMs ?? 60000, // 1 minute
      maxStoredEntries: config.maxStoredEntries ?? 10000,
      enableLogging: config.enableLogging ?? true,
      onRateLimitExceeded: config.onRateLimitExceeded ?? this.defaultRateLimitLogger,
      extractIdentifier: config.extractIdentifier ?? this.defaultIdentifierExtractor
    };

    // Start cleanup timer
    this.startCleanupTimer();
  }

  /**
   * Check rate limit for a request
   * Requirements: 7.1, 7.5
   */
  async checkRateLimit(req: Request): Promise<RateLimitResult> {
    const endpoint = this.normalizeEndpoint(req.path);
    const { config: endpointConfig, key: endpointKey } = this.getEndpointConfigAndKey(endpoint);
    const identifier = this.config.extractIdentifier(req, endpointConfig);
    const storeKey = `${identifier}:${endpointKey}`; // Use pattern key for shared rate limiting

    // Get or create rate limit entry
    let entry = this.rateLimitStore.get(storeKey);
    if (!entry) {
      entry = this.createRateLimitEntry(identifier, endpointKey);
      this.rateLimitStore.set(storeKey, entry);
    }

    // Clean expired requests from the sliding window
    const now = new Date(Date.now()); // Use Date.now() explicitly for mocking
    const windowStart = new Date(now.getTime() - (endpointConfig.windowSize * 1000));
    
    // Filter out expired requests
    const validRequests = entry.requests.filter(req => req.timestamp >= windowStart);
    entry.requests = validRequests;
    entry.windowStart = windowStart;

    // Count current requests in the window
    const requestCount = entry.requests.length;
    const remainingRequests = Math.max(0, endpointConfig.maxRequests - requestCount);
    const allowed = requestCount < endpointConfig.maxRequests;

    // Calculate reset time (end of current window)
    const resetTime = new Date(now.getTime() + (endpointConfig.windowSize * 1000));

    // Calculate retry-after if rate limited
    let retryAfter: number | undefined;
    if (!allowed && entry.requests.length > 0) {
      // Find the oldest request in the window
      const oldestRequest = entry.requests[0];
      if (oldestRequest) {
        const timeUntilOldestExpires = (oldestRequest.timestamp.getTime() + (endpointConfig.windowSize * 1000)) - now.getTime();
        retryAfter = Math.ceil(timeUntilOldestExpires / 1000);
      }
    }

    return {
      allowed,
      remainingRequests,
      resetTime,
      ...(retryAfter !== undefined && { retryAfter }),
      windowStart,
      requestCount
    };
  }

  /**
   * Increment request counter for successful requests
   * Requirements: 7.1
   */
  async incrementCounter(req: Request): Promise<void> {
    const endpoint = this.normalizeEndpoint(req.path);
    const { config: endpointConfig, key: endpointKey } = this.getEndpointConfigAndKey(endpoint);
    const identifier = this.config.extractIdentifier(req, endpointConfig);
    const storeKey = `${identifier}:${endpointKey}`;

    // Get or create rate limit entry
    let entry = this.rateLimitStore.get(storeKey);
    if (!entry) {
      entry = this.createRateLimitEntry(identifier, endpointKey);
      this.rateLimitStore.set(storeKey, entry);
    }

    // Add new request record
    const deviceId = this.extractDeviceId(req);
    const userId = this.extractUserId(req);
    
    const requestRecord: RequestRecord = {
      timestamp: new Date(Date.now()), // Use Date.now() explicitly for mocking
      ipAddress: this.extractIPAddress(req),
      userAgent: req.get('User-Agent') || 'unknown',
      ...(deviceId && { deviceId }),
      ...(userId && { userId })
    };

    entry.requests.push(requestRecord);
    entry.lastRequest = requestRecord.timestamp;

    // Enforce storage limits
    this.enforceStorageLimits();
  }

  /**
   * Get remaining requests for a specific identifier and endpoint
   * Requirements: 7.2
   */
  async getRemainingRequests(req: Request): Promise<number> {
    const result = await this.checkRateLimit(req);
    return result.remainingRequests;
  }

  /**
   * Express middleware function for rate limiting
   * Requirements: 7.1, 7.2, 7.3
   */
  middleware = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const rateLimitResult = await this.checkRateLimit(req);

      // Set rate limit headers (Requirements 7.2)
      this.setRateLimitHeaders(res, rateLimitResult);

      if (!rateLimitResult.allowed) {
        // Log rate limit violation (Requirements 7.4)
        if (this.config.enableLogging) {
          const deviceId = this.extractDeviceId(req);
          const userId = this.extractUserId(req);
          
          const violation: RateLimitViolation = {
            identifier: this.config.extractIdentifier(req, this.getEndpointConfig(req.path)),
            endpoint: req.path,
            requestCount: rateLimitResult.requestCount,
            maxRequests: this.getEndpointConfig(req.path).maxRequests,
            windowSize: this.getEndpointConfig(req.path).windowSize,
            ipAddress: this.extractIPAddress(req),
            userAgent: req.get('User-Agent') || 'unknown',
            ...(deviceId && { deviceId }),
            ...(userId && { userId }),
            timestamp: new Date()
          };

          this.config.onRateLimitExceeded(violation);
        }

        // Return rate limit exceeded response (Requirements 7.2)
        res.status(429).json({
          error: 'Too many requests',
          retryAfter: rateLimitResult.retryAfter,
          resetTime: rateLimitResult.resetTime.toISOString(),
          timestamp: new Date().toISOString()
        });
        return;
      }

      // Increment counter for allowed requests
      await this.incrementCounter(req);

      // Continue to next middleware
      next();
    } catch (error) {
      console.error('Rate limiter error:', error);
      // Fail open - allow request to continue on error
      next();
    }
  };

  /**
   * Set appropriate HTTP headers for rate limiting
   * Requirements: 7.2
   */
  private setRateLimitHeaders(res: Response, result: RateLimitResult): void {
    res.set({
      'X-RateLimit-Limit': this.getEndpointConfig('').maxRequests.toString(),
      'X-RateLimit-Remaining': result.remainingRequests.toString(),
      'X-RateLimit-Reset': Math.ceil(result.resetTime.getTime() / 1000).toString(),
      'X-RateLimit-Window': this.getEndpointConfig('').windowSize.toString()
    });

    if (result.retryAfter) {
      res.set('Retry-After', result.retryAfter.toString());
    }
  }

  /**
   * Get endpoint-specific configuration and return both config and pattern key
   * Requirements: 7.3
   */
  private getEndpointConfigAndKey(endpoint: string): { config: RateLimitConfig; key: string } {
    const normalizedEndpoint = this.normalizeEndpoint(endpoint);
    
    // Check for exact endpoint match
    if (this.config.endpointConfigs[normalizedEndpoint]) {
      return {
        config: this.config.endpointConfigs[normalizedEndpoint],
        key: normalizedEndpoint
      };
    }

    // Check for pattern matches
    for (const [pattern, config] of Object.entries(this.config.endpointConfigs)) {
      if (this.matchesPattern(normalizedEndpoint, pattern)) {
        return {
          config,
          key: pattern // Use pattern as key for shared rate limiting
        };
      }
    }

    // Return default configuration
    return {
      config: this.config.defaultConfig,
      key: normalizedEndpoint
    };
  }

  /**
   * Get endpoint-specific configuration (backward compatibility)
   * Requirements: 7.3
   */
  private getEndpointConfig(endpoint: string): RateLimitConfig {
    return this.getEndpointConfigAndKey(endpoint).config;
  }

  /**
   * Normalize endpoint path for consistent matching
   */
  private normalizeEndpoint(path: string): string {
    // Remove query parameters and trailing slashes
    const cleanPath = path?.split('?')[0]?.replace(/\/$/, '');
    return cleanPath || '/';
  }

  /**
   * Check if endpoint matches a pattern
   */
  private matchesPattern(endpoint: string, pattern: string): boolean {
    // Simple pattern matching - could be enhanced with regex
    if (pattern.includes('*')) {
      const regexPattern = pattern.replace(/\*/g, '.*');
      const regex = new RegExp(`^${regexPattern}$`);
      return regex.test(endpoint);
    }
    
    // Check if endpoint starts with pattern (for prefix matching)
    if (pattern.endsWith('/')) {
      return endpoint.startsWith(pattern);
    }
    
    return endpoint === pattern;
  }

  /**
   * Create new rate limit entry
   */
  private createRateLimitEntry(identifier: string, endpoint: string): RateLimitEntry {
    const now = new Date(Date.now()); // Use Date.now() explicitly for mocking
    return {
      identifier,
      endpoint,
      requests: [],
      windowStart: now,
      lastRequest: now
    };
  }

  /**
   * Default identifier extraction logic
   * Requirements: 7.1, 7.3
   */
  private defaultIdentifierExtractor = (req: Request, config: RateLimitConfig): string => {
    switch (config.identifier) {
      case 'ip':
        return this.extractIPAddress(req);
      
      case 'device':
        const deviceId = this.extractDeviceId(req);
        return deviceId || this.extractIPAddress(req); // Fallback to IP
      
      case 'user':
        const userId = this.extractUserId(req);
        return userId || this.extractIPAddress(req); // Fallback to IP
      
      case 'composite':
        const ip = this.extractIPAddress(req);
        const device = this.extractDeviceId(req);
        const user = this.extractUserId(req);
        return `${ip}:${device || 'unknown'}:${user || 'unknown'}`;
      
      default:
        return this.extractIPAddress(req);
    }
  };

  /**
   * Extract IP address from request
   */
  private extractIPAddress(req: Request): string {
    return req.ip || 
           req.connection?.remoteAddress || 
           req.socket?.remoteAddress || 
           (req.connection as any)?.socket?.remoteAddress || 
           'unknown';
  }

  /**
   * Extract device ID from request (from auth context or headers)
   */
  private extractDeviceId(req: Request): string | undefined {
    // Try to get from authenticated request context
    const authReq = req as any;
    if (authReq.auth?.deviceId) {
      return authReq.auth.deviceId;
    }

    // Try to get from custom header (for pre-auth requests)
    return req.get('X-Device-ID') || undefined;
  }

  /**
   * Extract user ID from request (from auth context)
   */
  private extractUserId(req: Request): string | undefined {
    const authReq = req as any;
    return authReq.auth?.userId || undefined;
  }

  /**
   * Default rate limit violation logger
   * Requirements: 7.4
   */
  private defaultRateLimitLogger = (violation: RateLimitViolation): void => {
    console.log(`[RATE_LIMIT] Exceeded for ${violation.identifier} on ${violation.endpoint}:`, {
      requestCount: violation.requestCount,
      maxRequests: violation.maxRequests,
      windowSize: violation.windowSize,
      ipAddress: violation.ipAddress,
      deviceId: violation.deviceId,
      userId: violation.userId,
      timestamp: violation.timestamp.toISOString()
    });
  };

  /**
   * Start cleanup timer for expired entries
   */
  private startCleanupTimer(): void {
    this.cleanupTimer = setInterval(() => {
      this.cleanupExpiredEntries();
    }, this.config.cleanupIntervalMs);
  }

  /**
   * Clean up expired rate limit entries
   */
  private cleanupExpiredEntries(): void {
    const now = new Date();
    const maxAge = Math.max(...Object.values(this.config.endpointConfigs).map(c => c.windowSize)) * 1000;
    const cutoffTime = new Date(now.getTime() - maxAge);

    for (const [key, entry] of this.rateLimitStore.entries()) {
      // Remove entries that haven't been used recently
      if (entry.lastRequest < cutoffTime) {
        this.rateLimitStore.delete(key);
        continue;
      }

      // Clean expired requests from active entries
      const endpointConfig = this.getEndpointConfig(entry.endpoint);
      const windowStart = new Date(now.getTime() - (endpointConfig.windowSize * 1000));
      entry.requests = entry.requests.filter(req => req.timestamp >= windowStart);
      entry.windowStart = windowStart;
    }
  }

  /**
   * Enforce storage limits to prevent memory exhaustion
   */
  private enforceStorageLimits(): void {
    if (this.rateLimitStore.size <= this.config.maxStoredEntries) {
      return;
    }

    // Remove oldest entries when limit is exceeded
    const entries = Array.from(this.rateLimitStore.entries());
    entries.sort((a, b) => a[1].lastRequest.getTime() - b[1].lastRequest.getTime());

    const removeCount = this.rateLimitStore.size - this.config.maxStoredEntries;
    for (let i = 0; i < removeCount && i < entries.length; i++) {
      const entryKey = entries[i]?.[0];
      if (entryKey) {
        this.rateLimitStore.delete(entryKey);
      }
    }
  }

  /**
   * Get rate limiter statistics
   */
  getStats(): {
    totalEntries: number;
    activeWindows: number;
    totalRequests: number;
    topIdentifiers: Array<{ identifier: string; requestCount: number }>;
    topEndpoints: Array<{ endpoint: string; requestCount: number }>;
    memoryUsage: number;
  } {
    let totalRequests = 0;
    const identifierCounts: Record<string, number> = {};
    const endpointCounts: Record<string, number> = {};

    for (const entry of this.rateLimitStore.values()) {
      const requestCount = entry.requests.length;
      totalRequests += requestCount;
      
      identifierCounts[entry.identifier] = (identifierCounts[entry.identifier] || 0) + requestCount;
      endpointCounts[entry.endpoint] = (endpointCounts[entry.endpoint] || 0) + requestCount;
    }

    const topIdentifiers = Object.entries(identifierCounts)
      .map(([identifier, requestCount]) => ({ identifier, requestCount }))
      .sort((a, b) => b.requestCount - a.requestCount)
      .slice(0, 10);

    const topEndpoints = Object.entries(endpointCounts)
      .map(([endpoint, requestCount]) => ({ endpoint, requestCount }))
      .sort((a, b) => b.requestCount - a.requestCount)
      .slice(0, 10);

    return {
      totalEntries: this.rateLimitStore.size,
      activeWindows: this.rateLimitStore.size,
      totalRequests,
      topIdentifiers,
      topEndpoints,
      memoryUsage: this.estimateMemoryUsage()
    };
  }

  /**
   * Estimate memory usage of the rate limiter
   */
  private estimateMemoryUsage(): number {
    // Rough estimation of memory usage in bytes
    let totalSize = 0;
    
    for (const entry of this.rateLimitStore.values()) {
      // Estimate size of entry object and requests array
      totalSize += 200; // Base entry object
      totalSize += entry.requests.length * 150; // Each request record
    }
    
    return totalSize;
  }

  /**
   * Clear all rate limit data (for testing)
   */
  clearAll(): void {
    this.rateLimitStore.clear();
  }

  /**
   * Stop cleanup timer and clean up resources
   */
  destroy(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = undefined;
    }
    this.rateLimitStore.clear();
  }

  /**
   * Create a rate limiter with common configurations
   */
  static createWithDefaults(overrides: Partial<RateLimiterConfig> = {}): RateLimiter {
    const defaultConfig: RateLimiterConfig = {
      defaultConfig: {
        windowSize: 60, // 1 minute
        maxRequests: 100,
        identifier: 'ip'
      },
      endpointConfigs: {
        '/api/auth/challenge': {
          windowSize: 60,
          maxRequests: 10,
          identifier: 'ip',
          endpointType: 'challenge'
        },
        '/api/auth/register-device': {
          windowSize: 300, // 5 minutes
          maxRequests: 5,
          identifier: 'ip',
          endpointType: 'registration'
        },
        '/api/auth/*': {
          windowSize: 60,
          maxRequests: 20,
          identifier: 'composite',
          endpointType: 'auth'
        },
        '/api/*': {
          windowSize: 60,
          maxRequests: 100,
          identifier: 'device',
          endpointType: 'api'
        }
      },
      cleanupIntervalMs: 60000,
      maxStoredEntries: 10000,
      enableLogging: true
    };

    return new RateLimiter({ ...defaultConfig, ...overrides });
  }
}

/**
 * Factory function to create rate limiter middleware
 */
export function createRateLimiterMiddleware(config?: Partial<RateLimiterConfig>) {
  const rateLimiter = RateLimiter.createWithDefaults(config);
  return rateLimiter.middleware;
}

/**
 * Utility function to create endpoint-specific rate limiter
 */
export function createEndpointRateLimiter(
  endpoint: string,
  config: RateLimitConfig,
  globalConfig?: Partial<RateLimiterConfig>
) {
  const rateLimiterConfig: RateLimiterConfig = {
    defaultConfig: config,
    endpointConfigs: {
      [endpoint]: config
    },
    ...globalConfig
  };

  return new RateLimiter(rateLimiterConfig);
}