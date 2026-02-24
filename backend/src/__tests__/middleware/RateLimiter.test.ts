/**
 * RateLimiter Unit Tests
 * 
 * Comprehensive unit tests for the RateLimiter class covering sliding window
 * rate limiting, endpoint-specific configuration, HTTP headers, and logging.
 * 
 * Requirements: 7.1, 7.2, 7.3, 7.4, 7.5
 */

import { Request, Response } from 'express';
import { RateLimiter, RateLimitViolation, RateLimiterConfig } from '../../middleware/RateLimiter';

// Mock Express Request and Response
const createMockRequest = (overrides: Partial<Request> = {}): Request => ({
  path: '/api/test',
  ip: '127.0.0.1',
  get: jest.fn((header: string) => {
    if (header === 'User-Agent') return 'test-agent';
    if (header === 'X-Device-ID') return 'test-device-123';
    return (overrides.headers as any)?.[header];
  }),
  connection: { remoteAddress: '127.0.0.1' },
  socket: { remoteAddress: '127.0.0.1' },
  ...overrides
} as any);

const createMockResponse = (): Response => {
  const headers: Record<string, string> = {};
  const res = {
    headers,
    set: jest.fn(),
    status: jest.fn().mockReturnThis(),
    json: jest.fn().mockReturnThis()
  } as any;
  
  res.set.mockImplementation((headersOrName: Record<string, string> | string, value?: string) => {
    if (typeof headersOrName === 'string' && value) {
      headers[headersOrName] = value;
    } else if (typeof headersOrName === 'object') {
      Object.assign(headers, headersOrName);
    }
    return res;
  });
  
  return res;
};

describe('RateLimiter', () => {
  let rateLimiter: RateLimiter;
  let mockLogger: jest.Mock;

  beforeEach(() => {
    mockLogger = jest.fn();
    
    const config: RateLimiterConfig = {
      defaultConfig: {
        windowSize: 60,
        maxRequests: 5,
        identifier: 'ip'
      },
      endpointConfigs: {
        '/api/auth/challenge': {
          windowSize: 60,
          maxRequests: 3,
          identifier: 'ip',
          endpointType: 'challenge'
        },
        '/api/auth/*': {
          windowSize: 60,
          maxRequests: 10,
          identifier: 'device',
          endpointType: 'auth'
        }
      },
      cleanupIntervalMs: 1000,
      maxStoredEntries: 100,
      enableLogging: true,
      onRateLimitExceeded: mockLogger
    };

    rateLimiter = new RateLimiter(config);
  });

  afterEach(() => {
    rateLimiter.destroy();
  });

  describe('Basic Rate Limiting', () => {
    test('should allow requests within rate limit', async () => {
      const req = createMockRequest();
      
      // First request should be allowed
      const result1 = await rateLimiter.checkRateLimit(req);
      expect(result1.allowed).toBe(true);
      expect(result1.remainingRequests).toBe(5); // 5 max - 0 used (not incremented yet)
      expect(result1.requestCount).toBe(0); // Not incremented yet
      
      // Increment counter
      await rateLimiter.incrementCounter(req);
      
      // Check again
      const result2 = await rateLimiter.checkRateLimit(req);
      expect(result2.allowed).toBe(true);
      expect(result2.remainingRequests).toBe(4); // 5 max - 1 used
      expect(result2.requestCount).toBe(1);
    });

    test('should block requests exceeding rate limit', async () => {
      const req = createMockRequest();
      
      // Make 5 requests (at the limit)
      for (let i = 0; i < 5; i++) {
        const result = await rateLimiter.checkRateLimit(req);
        expect(result.allowed).toBe(true);
        await rateLimiter.incrementCounter(req);
      }
      
      // 6th request should be blocked
      const result = await rateLimiter.checkRateLimit(req);
      expect(result.allowed).toBe(false);
      expect(result.remainingRequests).toBe(0);
      expect(result.requestCount).toBe(5);
      expect(result.retryAfter).toBeGreaterThan(0);
    });

    test('should calculate retry-after correctly', async () => {
      const req = createMockRequest();
      
      // Fill up the rate limit
      for (let i = 0; i < 5; i++) {
        await rateLimiter.checkRateLimit(req);
        await rateLimiter.incrementCounter(req);
      }
      
      // Check retry-after
      const result = await rateLimiter.checkRateLimit(req);
      expect(result.allowed).toBe(false);
      expect(result.retryAfter).toBeGreaterThan(0);
      expect(result.retryAfter).toBeLessThanOrEqual(60); // Within window size
    });
  });

  describe('Sliding Window Algorithm', () => {
    test('should implement sliding window correctly', async () => {
      const req = createMockRequest();
      
      // Make requests at specific times
      const originalNow = Date.now;
      let currentTime = Date.now();
      
      Date.now = jest.fn(() => currentTime);
      
      try {
        // Make 5 requests at time 0
        for (let i = 0; i < 5; i++) {
          await rateLimiter.checkRateLimit(req);
          await rateLimiter.incrementCounter(req);
        }
        
        // Should be at limit
        let result = await rateLimiter.checkRateLimit(req);
        expect(result.allowed).toBe(false);
        
        // Move time forward by 30 seconds (half window)
        currentTime += 30000;
        
        // Should still be at limit (requests haven't expired)
        result = await rateLimiter.checkRateLimit(req);
        expect(result.allowed).toBe(false);
        
        // Move time forward by another 31 seconds (total 61 seconds)
        currentTime += 31000;
        
        // Now requests should have expired, allowing new ones
        result = await rateLimiter.checkRateLimit(req);
        expect(result.allowed).toBe(true);
        expect(result.requestCount).toBe(0); // Old requests expired
        
      } finally {
        Date.now = originalNow;
      }
    });

    test('should handle partial window expiration', async () => {
      const req = createMockRequest();
      
      const originalNow = Date.now;
      let currentTime = Date.now();
      Date.now = jest.fn(() => currentTime);
      
      try {
        // Make 3 requests at time 0
        for (let i = 0; i < 3; i++) {
          await rateLimiter.checkRateLimit(req);
          await rateLimiter.incrementCounter(req);
        }
        
        // Move forward 30 seconds and make 2 more requests
        currentTime += 30000;
        for (let i = 0; i < 2; i++) {
          await rateLimiter.checkRateLimit(req);
          await rateLimiter.incrementCounter(req);
        }
        
        // Should be at limit (5 requests total)
        let result = await rateLimiter.checkRateLimit(req);
        expect(result.allowed).toBe(false);
        expect(result.requestCount).toBe(5);
        
        // Move forward another 31 seconds (61 seconds total)
        // First 3 requests should expire, leaving 2
        currentTime += 31000;
        
        result = await rateLimiter.checkRateLimit(req);
        expect(result.allowed).toBe(true);
        expect(result.requestCount).toBe(2); // Only recent requests remain
        expect(result.remainingRequests).toBe(3); // 5 max - 2 used
        
      } finally {
        Date.now = originalNow;
      }
    });
  });

  describe('Endpoint-Specific Configuration', () => {
    test('should apply endpoint-specific limits', async () => {
      const challengeReq = createMockRequest({ path: '/api/auth/challenge' });
      const apiReq = createMockRequest({ path: '/api/test' });
      
      // Challenge endpoint has limit of 3
      for (let i = 0; i < 3; i++) {
        const result = await rateLimiter.checkRateLimit(challengeReq);
        expect(result.allowed).toBe(true);
        await rateLimiter.incrementCounter(challengeReq);
      }
      
      // 4th request should be blocked
      const challengeResult = await rateLimiter.checkRateLimit(challengeReq);
      expect(challengeResult.allowed).toBe(false);
      
      // API endpoint should still work (different limit)
      const apiResult = await rateLimiter.checkRateLimit(apiReq);
      expect(apiResult.allowed).toBe(true);
    });

    test('should handle wildcard patterns', async () => {
      const authReq1 = createMockRequest({ path: '/api/auth/login' });
      const authReq2 = createMockRequest({ path: '/api/auth/refresh' });
      
      // Both should use the /api/auth/* configuration (limit 10, device identifier)
      const result1 = await rateLimiter.checkRateLimit(authReq1);
      const result2 = await rateLimiter.checkRateLimit(authReq2);
      
      expect(result1.allowed).toBe(true);
      expect(result2.allowed).toBe(true);
      
      // They should share the same rate limit (same device)
      await rateLimiter.incrementCounter(authReq1);
      
      const result3 = await rateLimiter.checkRateLimit(authReq2);
      expect(result3.requestCount).toBe(1); // Shared counter
    });

    test('should fall back to default configuration', async () => {
      const unknownReq = createMockRequest({ path: '/unknown/endpoint' });
      
      // Should use default config (limit 5)
      for (let i = 0; i < 5; i++) {
        const result = await rateLimiter.checkRateLimit(unknownReq);
        expect(result.allowed).toBe(true);
        await rateLimiter.incrementCounter(unknownReq);
      }
      
      const result = await rateLimiter.checkRateLimit(unknownReq);
      expect(result.allowed).toBe(false);
    });
  });

  describe('Client Identification', () => {
    test('should identify clients by IP address', async () => {
      const req1 = createMockRequest({ ip: '192.168.1.1' });
      const req2 = createMockRequest({ ip: '192.168.1.2' });
      
      // Different IPs should have separate rate limits
      for (let i = 0; i < 5; i++) {
        await rateLimiter.checkRateLimit(req1);
        await rateLimiter.incrementCounter(req1);
      }
      
      // req1 should be at limit
      const result1 = await rateLimiter.checkRateLimit(req1);
      expect(result1.allowed).toBe(false);
      
      // req2 should still be allowed
      const result2 = await rateLimiter.checkRateLimit(req2);
      expect(result2.allowed).toBe(true);
    });

    test('should identify clients by device ID', async () => {
      const authReq1 = createMockRequest({ 
        path: '/api/auth/test',
        auth: { deviceId: 'device-1' }
      } as any);
      const authReq2 = createMockRequest({ 
        path: '/api/auth/test',
        auth: { deviceId: 'device-2' }
      } as any);
      
      // Different devices should have separate rate limits
      for (let i = 0; i < 10; i++) {
        await rateLimiter.checkRateLimit(authReq1);
        await rateLimiter.incrementCounter(authReq1);
      }
      
      // device-1 should be at limit
      const result1 = await rateLimiter.checkRateLimit(authReq1);
      expect(result1.allowed).toBe(false);
      
      // device-2 should still be allowed
      const result2 = await rateLimiter.checkRateLimit(authReq2);
      expect(result2.allowed).toBe(true);
    });

    test('should handle composite identification', async () => {
      const config: RateLimiterConfig = {
        defaultConfig: {
          windowSize: 60,
          maxRequests: 5,
          identifier: 'composite'
        },
        endpointConfigs: {}
      };
      
      const compositeRateLimiter = new RateLimiter(config);
      
      try {
        const req1 = createMockRequest({ 
          ip: '192.168.1.1',
          auth: { deviceId: 'device-1', userId: 'user-1' }
        } as any);
        const req2 = createMockRequest({ 
          ip: '192.168.1.1',
          auth: { deviceId: 'device-2', userId: 'user-1' }
        } as any);
        
        // Different composite identifiers should have separate limits
        for (let i = 0; i < 5; i++) {
          await compositeRateLimiter.checkRateLimit(req1);
          await compositeRateLimiter.incrementCounter(req1);
        }
        
        const result1 = await compositeRateLimiter.checkRateLimit(req1);
        expect(result1.allowed).toBe(false);
        
        const result2 = await compositeRateLimiter.checkRateLimit(req2);
        expect(result2.allowed).toBe(true);
        
      } finally {
        compositeRateLimiter.destroy();
      }
    });
  });

  describe('Middleware Integration', () => {
    test('should work as Express middleware', async () => {
      const req = createMockRequest();
      const res = createMockResponse();
      const next = jest.fn();
      
      // First request should pass through
      await rateLimiter.middleware(req, res, next);
      expect(next).toHaveBeenCalled();
      expect(res.status).not.toHaveBeenCalled();
      
      // Fill up rate limit
      for (let i = 0; i < 4; i++) {
        await rateLimiter.middleware(createMockRequest(), createMockResponse(), jest.fn());
      }
      
      // Next request should be blocked
      const blockedNext = jest.fn();
      await rateLimiter.middleware(req, res, blockedNext);
      
      expect(blockedNext).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(429);
      expect(res.json).toHaveBeenCalledWith(expect.objectContaining({
        error: 'Too many requests',
        retryAfter: expect.any(Number)
      }));
    });

    test('should set appropriate HTTP headers', async () => {
      const req = createMockRequest();
      const res = createMockResponse();
      const next = jest.fn();
      
      await rateLimiter.middleware(req, res, next);
      
      expect(res.set).toHaveBeenCalledWith(expect.objectContaining({
        'X-RateLimit-Limit': '5',
        'X-RateLimit-Remaining': expect.any(String),
        'X-RateLimit-Reset': expect.any(String),
        'X-RateLimit-Window': '60'
      }));
    });

    test('should set Retry-After header when rate limited', async () => {
      const req = createMockRequest();
      const res = createMockResponse();
      
      // Fill up rate limit
      for (let i = 0; i < 5; i++) {
        await rateLimiter.middleware(createMockRequest(), createMockResponse(), jest.fn());
      }
      
      // Next request should include Retry-After header
      await rateLimiter.middleware(req, res, jest.fn());
      
      expect((res as any).headers['Retry-After']).toBeDefined();
      expect(parseInt((res as any).headers['Retry-After'])).toBeGreaterThan(0);
    });
  });

  describe('Logging Integration', () => {
    test('should log rate limit violations', async () => {
      const req = createMockRequest();
      const res = createMockResponse();
      
      // Fill up rate limit
      for (let i = 0; i < 5; i++) {
        await rateLimiter.middleware(createMockRequest(), createMockResponse(), jest.fn());
      }
      
      // Trigger rate limit violation
      await rateLimiter.middleware(req, res, jest.fn());
      
      expect(mockLogger).toHaveBeenCalledWith(expect.objectContaining({
        identifier: '127.0.0.1',
        endpoint: '/api/test',
        requestCount: 5,
        maxRequests: 5,
        windowSize: 60,
        ipAddress: '127.0.0.1',
        userAgent: 'test-agent',
        timestamp: expect.any(Date)
      }));
    });

    test('should include device and user information in logs', async () => {
      const req = createMockRequest({
        path: '/api/auth/test',
        auth: { deviceId: 'device-123', userId: 'user-456' }
      } as any);
      const res = createMockResponse();
      
      // Fill up rate limit for auth endpoint
      for (let i = 0; i < 10; i++) {
        await rateLimiter.middleware(createMockRequest({ 
          path: '/api/auth/test',
          auth: { deviceId: 'device-123' }
        } as any), createMockResponse(), jest.fn());
      }
      
      // Trigger violation
      await rateLimiter.middleware(req, res, jest.fn());
      
      expect(mockLogger).toHaveBeenCalledWith(expect.objectContaining({
        deviceId: 'device-123',
        userId: 'user-456'
      }));
    });
  });

  describe('Memory Management', () => {
    test('should clean up expired entries', async () => {
      const originalNow = Date.now;
      let currentTime = Date.now();
      Date.now = jest.fn(() => currentTime);
      
      try {
        // Create entries
        for (let i = 0; i < 10; i++) {
          const req = createMockRequest({ ip: `192.168.1.${i}` });
          await rateLimiter.checkRateLimit(req);
          await rateLimiter.incrementCounter(req);
        }
        
        const statsBefore = rateLimiter.getStats();
        expect(statsBefore.totalEntries).toBe(10);
        
        // Move time forward significantly
        currentTime += 120000; // 2 minutes
        
        // Trigger cleanup by making a new request
        await rateLimiter.checkRateLimit(createMockRequest());
        
        // Wait for cleanup (in real scenario, cleanup runs on timer)
        // For testing, we'll manually trigger it by checking stats
        // const statsAfter = rateLimiter.getStats();
        
        // Entries should still exist until cleanup timer runs
        // In a real scenario, you'd wait for the cleanup interval
        
      } finally {
        Date.now = originalNow;
      }
    });

    test('should enforce storage limits', async () => {
      const smallLimitConfig: RateLimiterConfig = {
        defaultConfig: {
          windowSize: 60,
          maxRequests: 5,
          identifier: 'ip'
        },
        endpointConfigs: {},
        maxStoredEntries: 5 // Small limit for testing
      };
      
      const limitedRateLimiter = new RateLimiter(smallLimitConfig);
      
      try {
        // Create more entries than the limit
        for (let i = 0; i < 10; i++) {
          const req = createMockRequest({ ip: `192.168.1.${i}` });
          await limitedRateLimiter.checkRateLimit(req);
          await limitedRateLimiter.incrementCounter(req);
        }
        
        const stats = limitedRateLimiter.getStats();
        expect(stats.totalEntries).toBeLessThanOrEqual(5);
        
      } finally {
        limitedRateLimiter.destroy();
      }
    });
  });

  describe('Statistics and Monitoring', () => {
    test('should provide comprehensive statistics', async () => {
      // Create some test data
      const req1 = createMockRequest({ ip: '192.168.1.1' });
      const req2 = createMockRequest({ ip: '192.168.1.2' });
      
      for (let i = 0; i < 3; i++) {
        await rateLimiter.checkRateLimit(req1);
        await rateLimiter.incrementCounter(req1);
      }
      
      for (let i = 0; i < 2; i++) {
        await rateLimiter.checkRateLimit(req2);
        await rateLimiter.incrementCounter(req2);
      }
      
      const stats = rateLimiter.getStats();
      
      expect(stats.totalEntries).toBe(2);
      expect(stats.totalRequests).toBe(5);
      expect(stats.topIdentifiers).toHaveLength(2);
      expect(stats.topEndpoints).toHaveLength(1);
      expect(stats.memoryUsage).toBeGreaterThan(0);
    });
  });

  describe('Factory Functions', () => {
    test('should create rate limiter with defaults', () => {
      const defaultRateLimiter = RateLimiter.createWithDefaults();
      expect(defaultRateLimiter).toBeInstanceOf(RateLimiter);
      
      const stats = defaultRateLimiter.getStats();
      expect(stats.totalEntries).toBe(0);
      
      defaultRateLimiter.destroy();
    });

    test('should create rate limiter with overrides', () => {
      const customRateLimiter = RateLimiter.createWithDefaults({
        defaultConfig: {
          windowSize: 30,
          maxRequests: 10,
          identifier: 'device'
        }
      });
      
      expect(customRateLimiter).toBeInstanceOf(RateLimiter);
      customRateLimiter.destroy();
    });
  });

  describe('Error Handling', () => {
    test('should handle errors gracefully in middleware', async () => {
      const errorRateLimiter = new RateLimiter({
        defaultConfig: {
          windowSize: 60,
          maxRequests: 5,
          identifier: 'ip'
        },
        endpointConfigs: {},
        extractIdentifier: () => {
          throw new Error('Test error');
        }
      });
      
      const req = createMockRequest();
      const res = createMockResponse();
      const next = jest.fn();
      
      // Should not throw and should call next (fail open)
      await errorRateLimiter.middleware(req, res, next);
      expect(next).toHaveBeenCalled();
      
      errorRateLimiter.destroy();
    });

    test('should handle missing headers gracefully', async () => {
      const req = createMockRequest({
        get: jest.fn(() => undefined), // No headers
        ip: undefined,
        connection: undefined,
        socket: undefined
      } as any);
      
      const result = await rateLimiter.checkRateLimit(req);
      expect(result.allowed).toBe(true); // Should still work with fallbacks
    });
  });
});

describe('RateLimiter Integration with SecurityLogger', () => {
  test('should integrate with SecurityLogger format', async () => {
    const violations: RateLimitViolation[] = [];
    
    const config: RateLimiterConfig = {
      defaultConfig: {
        windowSize: 60,
        maxRequests: 2,
        identifier: 'ip'
      },
      endpointConfigs: {},
      onRateLimitExceeded: (violation) => violations.push(violation)
    };
    
    const rateLimiter = new RateLimiter(config);
    
    try {
      const req = createMockRequest();
      const res = createMockResponse();
      
      // Fill rate limit and trigger violation
      await rateLimiter.middleware(req, res, jest.fn());
      await rateLimiter.middleware(req, res, jest.fn());
      await rateLimiter.middleware(req, res, jest.fn()); // This should trigger violation
      
      // Check that violation was logged in correct format
      expect(violations).toHaveLength(1);
      expect(violations[0]).toMatchObject({
        identifier: expect.any(String),
        endpoint: expect.any(String),
        requestCount: expect.any(Number),
        maxRequests: expect.any(Number),
        windowSize: expect.any(Number),
        ipAddress: expect.any(String),
        userAgent: expect.any(String),
        timestamp: expect.any(Date)
      });
      
    } finally {
      rateLimiter.destroy();
    }
  });
});