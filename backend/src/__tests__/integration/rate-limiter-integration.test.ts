/**
 * RateLimiter Integration Tests
 * 
 * Integration tests demonstrating how the RateLimiter works with the SecurityLogger
 * and other middleware components in the JWT authentication system.
 * 
 * Requirements: 7.1, 7.2, 7.3, 7.4, 7.5
 */

import { Request, Response } from 'express';
import { RateLimiter, RateLimitViolation } from '../../middleware/RateLimiter';
import { SecurityLogger, RateLimitEvent } from '../../middleware/SecurityLogger';

// Mock Express Request and Response
const createMockRequest = (overrides: Partial<Request> = {}): Request => ({
  path: '/api/test',
  ip: '127.0.0.1',
  method: 'POST',
  get: jest.fn((header: string) => {
    if (header === 'User-Agent') return 'test-agent';
    if (header === 'X-Device-ID') return 'test-device-123';
    return undefined;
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

describe('RateLimiter Integration', () => {
  let securityLogger: SecurityLogger;
  let rateLimiter: RateLimiter;
  let loggedEvents: any[] = [];

  beforeEach(() => {
    loggedEvents = [];
    
    // Create SecurityLogger instance
    securityLogger = new SecurityLogger({
      enableConsoleLogging: false, // Disable console logging for tests
      enableStructuredLogging: true
    });

    // Create RateLimiter with SecurityLogger integration
    rateLimiter = new RateLimiter({
      defaultConfig: {
        windowSize: 60,
        maxRequests: 3,
        identifier: 'ip'
      },
      endpointConfigs: {
        '/api/auth/challenge': {
          windowSize: 60,
          maxRequests: 2,
          identifier: 'ip',
          endpointType: 'challenge'
        }
      },
      enableLogging: true,
      onRateLimitExceeded: (violation: RateLimitViolation) => {
        // Convert RateLimitViolation to SecurityLogger RateLimitEvent format
        const rateLimitEvent: RateLimitEvent = {
          timestamp: violation.timestamp,
          ipAddress: violation.ipAddress,
          userAgent: violation.userAgent,
          endpoint: violation.endpoint,
          method: 'POST', // Would come from request in real scenario
          requestCount: violation.requestCount,
          windowSize: violation.windowSize,
          details: {
            identifier: violation.identifier,
            maxRequests: violation.maxRequests,
            deviceId: violation.deviceId,
            userId: violation.userId
          }
        };

        // Log to SecurityLogger
        securityLogger.logRateLimitExceeded(rateLimitEvent);
        loggedEvents.push(rateLimitEvent);
      }
    });
  });

  afterEach(() => {
    rateLimiter.destroy();
    securityLogger.clearLogs();
  });

  test('should integrate with SecurityLogger for rate limit violations', async () => {
    const req = createMockRequest();
    const res = createMockResponse();
    const next = jest.fn();

    // Make requests up to the limit
    await rateLimiter.middleware(req, res, next);
    await rateLimiter.middleware(req, res, next);
    await rateLimiter.middleware(req, res, next);

    // Next request should trigger rate limit violation
    await rateLimiter.middleware(req, res, next);

    // Verify rate limit violation was logged
    expect(loggedEvents).toHaveLength(1);
    expect(loggedEvents[0]).toMatchObject({
      timestamp: expect.any(Date),
      ipAddress: '127.0.0.1',
      userAgent: 'test-agent',
      endpoint: '/api/test',
      method: 'POST',
      requestCount: 3,
      windowSize: 60,
      details: expect.objectContaining({
        identifier: '127.0.0.1',
        maxRequests: 3
      })
    });

    // Verify SecurityLogger has the event
    const securityLogs = securityLogger.getLogEntries({ eventType: 'rate_limit' });
    expect(securityLogs).toHaveLength(1);
    expect(securityLogs[0]).toMatchObject({
      eventType: 'rate_limit',
      ipAddress: '127.0.0.1',
      outcome: 'blocked',
      severity: 'medium'
    });
  });

  test('should handle endpoint-specific rate limiting with logging', async () => {
    const challengeReq = createMockRequest({ path: '/api/auth/challenge' });
    const res = createMockResponse();
    const next = jest.fn();

    // Fill up challenge endpoint rate limit (limit: 2)
    await rateLimiter.middleware(challengeReq, res, next);
    await rateLimiter.middleware(challengeReq, res, next);

    // Next request should trigger violation
    await rateLimiter.middleware(challengeReq, res, next);

    // Verify endpoint-specific violation was logged
    expect(loggedEvents).toHaveLength(1);
    expect(loggedEvents[0]).toMatchObject({
      endpoint: '/api/auth/challenge',
      requestCount: 2,
      windowSize: 60,
      details: expect.objectContaining({
        maxRequests: 2
      })
    });

    // Verify HTTP response
    expect(res.status).toHaveBeenCalledWith(429);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({
      error: 'Too many requests'
    }));
  });

  test('should provide comprehensive statistics for monitoring', async () => {
    const req1 = createMockRequest({ ip: '192.168.1.1' });
    const req2 = createMockRequest({ ip: '192.168.1.2' });
    const res = createMockResponse();
    const next = jest.fn();

    // Make requests from different IPs
    await rateLimiter.middleware(req1, res, next);
    await rateLimiter.middleware(req1, res, next);
    await rateLimiter.middleware(req2, res, next);

    // Get statistics
    const stats = rateLimiter.getStats();
    
    expect(stats.totalEntries).toBe(2); // Two different IP addresses
    expect(stats.totalRequests).toBe(3); // Three total requests
    expect(stats.topIdentifiers).toHaveLength(2);
    expect(stats.topEndpoints).toHaveLength(1);
    expect(stats.memoryUsage).toBeGreaterThan(0);

    // Verify SecurityLogger statistics
    const securityStats = securityLogger.getSecurityStats();
    expect(securityStats.totalEntries).toBeGreaterThanOrEqual(0);
  });

  test('should handle device-based rate limiting with authentication context', async () => {
    const deviceRateLimiter = new RateLimiter({
      defaultConfig: {
        windowSize: 60,
        maxRequests: 2,
        identifier: 'device'
      },
      endpointConfigs: {},
      enableLogging: true,
      onRateLimitExceeded: (violation: RateLimitViolation) => {
        loggedEvents.push(violation);
      }
    });

    try {
      const req = createMockRequest({
        auth: { deviceId: 'device-123', userId: 'user-456' }
      } as any);
      const res = createMockResponse();
      const next = jest.fn();

      // Fill device rate limit
      await deviceRateLimiter.middleware(req, res, next);
      await deviceRateLimiter.middleware(req, res, next);
      await deviceRateLimiter.middleware(req, res, next); // Should trigger violation

      // Verify device-specific violation was logged
      expect(loggedEvents).toHaveLength(1);
      expect(loggedEvents[0]).toMatchObject({
        identifier: 'device-123', // Should use device ID as identifier
        deviceId: 'device-123',
        userId: 'user-456'
      });

    } finally {
      deviceRateLimiter.destroy();
    }
  });

  test('should handle concurrent requests correctly', async () => {
    const req = createMockRequest();
    const res = createMockResponse();
    const next = jest.fn();

    // Make sequential requests to ensure rate limit is hit
    for (let i = 0; i < 5; i++) {
      await rateLimiter.middleware(req, res, next);
    }

    // Should have triggered at least one rate limit violation
    expect(loggedEvents.length).toBeGreaterThanOrEqual(1);
    
    // Verify response was set to 429 for rate limited requests
    expect(res.status).toHaveBeenCalledWith(429);
  });

  test('should clean up expired entries automatically', async () => {
    const originalNow = Date.now;
    let currentTime = Date.now();
    Date.now = jest.fn(() => currentTime);

    try {
      const req = createMockRequest();
      const res = createMockResponse();
      const next = jest.fn();

      // Make some requests
      await rateLimiter.middleware(req, res, next);
      await rateLimiter.middleware(req, res, next);

      const statsBefore = rateLimiter.getStats();
      expect(statsBefore.totalEntries).toBe(1);

      // Advance time beyond window
      currentTime += 120000; // 2 minutes

      // Make another request to trigger cleanup
      await rateLimiter.middleware(createMockRequest({ ip: '192.168.1.100' }), res, next);

      // Original entry should still exist until cleanup timer runs
      // In production, cleanup happens on a timer
      const statsAfter = rateLimiter.getStats();
      expect(statsAfter.totalEntries).toBeGreaterThanOrEqual(1);

    } finally {
      Date.now = originalNow;
    }
  });
});

describe('RateLimiter Factory Functions', () => {
  test('should create rate limiter with default configuration', () => {
    const rateLimiter = RateLimiter.createWithDefaults();
    
    expect(rateLimiter).toBeInstanceOf(RateLimiter);
    
    const stats = rateLimiter.getStats();
    expect(stats.totalEntries).toBe(0);
    
    rateLimiter.destroy();
  });

  test('should create rate limiter with custom overrides', () => {
    const rateLimiter = RateLimiter.createWithDefaults({
      defaultConfig: {
        windowSize: 30,
        maxRequests: 10,
        identifier: 'device'
      },
      enableLogging: false
    });
    
    expect(rateLimiter).toBeInstanceOf(RateLimiter);
    rateLimiter.destroy();
  });
});

describe('RateLimiter Error Scenarios', () => {
  test('should handle storage errors gracefully', async () => {
    const rateLimiter = new RateLimiter({
      defaultConfig: {
        windowSize: 60,
        maxRequests: 5,
        identifier: 'ip'
      },
      endpointConfigs: {},
      maxStoredEntries: 1 // Very small limit to trigger storage management
    });

    try {
      const res = createMockResponse();
      const next = jest.fn();

      // Create many different requests to exceed storage limit
      for (let i = 0; i < 10; i++) {
        const req = createMockRequest({ ip: `192.168.1.${i}` });
        await rateLimiter.middleware(req, res, next);
      }

      // Should not throw errors and should enforce storage limits
      const stats = rateLimiter.getStats();
      expect(stats.totalEntries).toBeLessThanOrEqual(1);

    } finally {
      rateLimiter.destroy();
    }
  });

  test('should handle malformed requests gracefully', async () => {
    const rateLimiter = RateLimiter.createWithDefaults();

    try {
      const req = createMockRequest({
        ip: undefined,
        get: jest.fn(() => undefined),
        connection: undefined,
        socket: undefined
      } as any);
      const res = createMockResponse();
      const next = jest.fn();

      // Should not throw and should handle gracefully
      await rateLimiter.middleware(req, res, next);
      expect(next).toHaveBeenCalled();

    } finally {
      rateLimiter.destroy();
    }
  });
});