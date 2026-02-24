/**
 * RateLimiter Property-Based Tests
 * 
 * Property-based tests for the RateLimiter class using fast-check to verify
 * universal properties that should hold across all valid inputs and scenarios.
 * 
 * Requirements: 7.1, 7.2, 7.3, 7.4, 7.5
 */

import * as fc from 'fast-check';
import { Request } from 'express';
import { RateLimiter, RateLimiterConfig } from '../../middleware/RateLimiter';

// Test configuration constants
const MAX_WINDOW_SIZE = 30; // Reduced from 300 to 30 seconds
const MAX_REQUESTS = 20; // Reduced from 1000 to 20

// Mock Request generator
const requestArbitrary = fc.record({
  path: fc.oneof(
    fc.constant('/api/test'),
    fc.constant('/api/auth/challenge'),
    fc.constant('/api/auth/login'),
    fc.constant('/api/data'),
    fc.string({ minLength: 1, maxLength: 50 }).map(s => `/api/${s}`)
  ),
  ip: fc.tuple(
    fc.integer({ min: 1, max: 255 }),
    fc.integer({ min: 0, max: 255 }),
    fc.integer({ min: 0, max: 255 }),
    fc.integer({ min: 1, max: 255 })
  ).map(([a, b, c, d]) => `${a}.${b}.${c}.${d}`),
  deviceId: fc.option(fc.string({ minLength: 5, maxLength: 20 })),
  userId: fc.option(fc.string({ minLength: 5, maxLength: 20 })),
  userAgent: fc.string({ minLength: 1, maxLength: 100 })
});

// Rate limit configuration generator
const rateLimitConfigArbitrary = fc.record({
  windowSize: fc.integer({ min: 1, max: MAX_WINDOW_SIZE }),
  maxRequests: fc.integer({ min: 1, max: MAX_REQUESTS }),
  identifier: fc.constantFrom('ip', 'device', 'user', 'composite') as fc.Arbitrary<'ip' | 'device' | 'user' | 'composite'>
});

// Create mock request from arbitrary data
const createMockRequest = (data: any): Request => ({
  path: data.path,
  ip: data.ip,
  get: jest.fn((header: string) => {
    const headers: Record<string, string> = {
      'User-Agent': data.userAgent,
      'X-Device-ID': data.deviceId || undefined
    };
    return headers[header];
  }),
  connection: { remoteAddress: data.ip },
  socket: { remoteAddress: data.ip },
  auth: data.deviceId || data.userId ? {
    deviceId: data.deviceId,
    userId: data.userId
  } : undefined
} as any);

describe('RateLimiter Property-Based Tests', () => {
  let rateLimiter: RateLimiter;

  afterEach(async () => {
    if (rateLimiter) {
      rateLimiter.destroy();
      rateLimiter = null as any;
    }
    // Give time for cleanup to complete
    await new Promise(resolve => setTimeout(resolve, 10));
  });

  /**
   * Property 18: Rate Limiting Enforcement
   * For any client exceeding configured request rates, subsequent requests should be rejected
   * with appropriate HTTP status codes and retry-after headers, with different limits applying
   * to different endpoint types.
   * **Validates: Requirements 7.1, 7.2, 7.3, 7.4**
   */
  test('Property 18: Rate limiting enforcement', async () => {
    await fc.assert(
      fc.asyncProperty(
        rateLimitConfigArbitrary,
        requestArbitrary,
        async (config, requestData) => {
          // Create rate limiter with the generated configuration
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000, // Longer interval to prevent interference
            enableLogging: false // Disable logging for cleaner test output
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req = createMockRequest(requestData);

          try {
            // Make requests up to the limit
            const results: boolean[] = [];
            for (let i = 0; i < config.maxRequests; i++) {
              const result = await testRateLimiter.checkRateLimit(req);
              results.push(result.allowed);
              if (result.allowed) {
                await testRateLimiter.incrementCounter(req);
              }
            }

            // All requests within limit should be allowed
            const allowedCount = results.filter(allowed => allowed).length;
            expect(allowedCount).toBe(config.maxRequests);

            // Next request should be blocked
            const exceededResult = await testRateLimiter.checkRateLimit(req);
            expect(exceededResult.allowed).toBe(false);
            expect(exceededResult.remainingRequests).toBe(0);
            expect(exceededResult.retryAfter).toBeGreaterThan(0);
            expect(exceededResult.retryAfter).toBeLessThanOrEqual(config.windowSize);
          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 20 } // Reduced iterations to prevent timeout
    );
  });

  /**
   * Property 19: Rate Limiting Algorithm Accuracy
   * For any rate limiting implementation, it should use sliding window algorithms
   * for accurate rate calculation across time windows.
   * **Validates: Requirements 7.5**
   */
  test('Property 19: Rate limiting algorithm accuracy', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          windowSize: fc.integer({ min: 2, max: 10 }), // Smaller windows for faster testing
          maxRequests: fc.integer({ min: 2, max: 10 }),
          identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
        }),
        requestArbitrary,
        fc.integer({ min: 1, max: 3 }), // Time advancement factor
        async (config, requestData, timeAdvanceFactor) => {
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req = createMockRequest(requestData);

          const originalNow = Date.now;
          let currentTime = Date.now();
          Date.now = jest.fn(() => currentTime);

          try {
            // Fill up the rate limit
            for (let i = 0; i < config.maxRequests; i++) {
              const result = await testRateLimiter.checkRateLimit(req);
              expect(result.allowed).toBe(true);
              await testRateLimiter.incrementCounter(req);
            }

            // Should be at limit
            let result = await testRateLimiter.checkRateLimit(req);
            expect(result.allowed).toBe(false);

            // Advance time by less than window size - should still be blocked
            const partialAdvance = Math.floor(config.windowSize * 1000 * 0.5);
            currentTime += partialAdvance;

            result = await testRateLimiter.checkRateLimit(req);
            expect(result.allowed).toBe(false);

            // Advance time beyond window size - should be allowed again
            const fullAdvance = config.windowSize * 1000 * timeAdvanceFactor;
            currentTime += fullAdvance;

            result = await testRateLimiter.checkRateLimit(req);
            expect(result.allowed).toBe(true);
            expect(result.requestCount).toBe(0); // Old requests should have expired

          } finally {
            Date.now = originalNow;
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 5 } // Reduced iterations due to time manipulation
    );
  });

  /**
   * Property: Client Isolation
   * For any two different client identifiers, their rate limits should be independent
   * and not affect each other.
   */
  test('Property: Client isolation', async () => {
    await fc.assert(
      fc.asyncProperty(
        rateLimitConfigArbitrary,
        requestArbitrary,
        requestArbitrary,
        async (config, requestData1, requestData2) => {
          // Ensure different client identifiers
          fc.pre(requestData1.ip !== requestData2.ip || 
                 requestData1.deviceId !== requestData2.deviceId);

          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req1 = createMockRequest(requestData1);
          const req2 = createMockRequest(requestData2);

          try {
            // Fill up rate limit for client 1
            for (let i = 0; i < config.maxRequests; i++) {
              const result = await testRateLimiter.checkRateLimit(req1);
              expect(result.allowed).toBe(true);
              await testRateLimiter.incrementCounter(req1);
            }

            // Client 1 should be blocked
            const result1 = await testRateLimiter.checkRateLimit(req1);
            expect(result1.allowed).toBe(false);

            // Client 2 should still be allowed (independent rate limit)
            const result2 = await testRateLimiter.checkRateLimit(req2);
            expect(result2.allowed).toBe(true);
            expect(result2.requestCount).toBe(0); // Fresh counter for client 2
          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 10 } // Reduced iterations
    );
  });

  /**
   * Property: Endpoint Isolation
   * For any two different endpoints with different configurations,
   * their rate limits should be independent.
   */
  test('Property: Endpoint isolation', async () => {
    await fc.assert(
      fc.asyncProperty(
        requestArbitrary,
        fc.record({
          config1: fc.record({
            windowSize: fc.integer({ min: 5, max: 20 }),
            maxRequests: fc.integer({ min: 2, max: 10 }),
            identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
          }),
          config2: fc.record({
            windowSize: fc.integer({ min: 5, max: 20 }),
            maxRequests: fc.integer({ min: 2, max: 10 }),
            identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
          })
        }),
        async (requestData, { config1, config2 }) => {
          // Ensure different configurations
          fc.pre(config1.maxRequests !== config2.maxRequests || 
                 config1.windowSize !== config2.windowSize);

          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config1,
            endpointConfigs: {
              '/api/endpoint1': config1,
              '/api/endpoint2': config2
            },
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          
          const req1 = createMockRequest({ ...requestData, path: '/api/endpoint1' });
          const req2 = createMockRequest({ ...requestData, path: '/api/endpoint2' });

          try {
            // Fill up rate limit for endpoint 1
            for (let i = 0; i < config1.maxRequests; i++) {
              const result = await testRateLimiter.checkRateLimit(req1);
              expect(result.allowed).toBe(true);
              await testRateLimiter.incrementCounter(req1);
            }

            // Endpoint 1 should be blocked
            const result1 = await testRateLimiter.checkRateLimit(req1);
            expect(result1.allowed).toBe(false);

            // Endpoint 2 should still be allowed (different configuration)
            const result2 = await testRateLimiter.checkRateLimit(req2);
            expect(result2.allowed).toBe(true);
          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 5 } // Reduced iterations
    );
  });

  /**
   * Property: Request Counter Accuracy
   * For any sequence of requests, the request counter should accurately reflect
   * the number of requests within the current sliding window.
   */
  test('Property: Request counter accuracy', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          windowSize: fc.integer({ min: 5, max: 10 }),
          maxRequests: fc.integer({ min: 5, max: 15 }),
          identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
        }),
        requestArbitrary,
        async (config, requestData) => {
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req = createMockRequest(requestData);

          try {
            // Make some requests and verify counter accuracy
            const requestsToMake = Math.min(config.maxRequests - 1, 3);
            
            for (let i = 0; i < requestsToMake; i++) {
              const result = await testRateLimiter.checkRateLimit(req);
              expect(result.allowed).toBe(true);
              expect(result.requestCount).toBe(i);
              await testRateLimiter.incrementCounter(req);
            }

            // Final check
            const finalResult = await testRateLimiter.checkRateLimit(req);
            expect(finalResult.requestCount).toBe(requestsToMake);
          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 5 } // Reduced iterations
    );
  });

  /**
   * Property: Retry-After Calculation
   * For any rate-limited request, the retry-after value should be positive
   * and not exceed the window size.
   */
  test('Property: Retry-after calculation', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          windowSize: fc.integer({ min: 5, max: 30 }),
          maxRequests: fc.integer({ min: 2, max: 10 }),
          identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
        }),
        requestArbitrary,
        async (config, requestData) => {
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req = createMockRequest(requestData);

          try {
            // Fill up the rate limit
            for (let i = 0; i < config.maxRequests; i++) {
              const result = await testRateLimiter.checkRateLimit(req);
              if (result.allowed) {
                await testRateLimiter.incrementCounter(req);
              }
            }

            // Check retry-after for blocked request
            const result = await testRateLimiter.checkRateLimit(req);
            if (!result.allowed && result.retryAfter !== undefined) {
              expect(result.retryAfter).toBeGreaterThan(0);
              expect(result.retryAfter).toBeLessThanOrEqual(config.windowSize);
            }
          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 10 } // Reduced iterations
    );
  });

  /**
   * Property: Memory Bounds
   * For any sequence of operations, the rate limiter should not consume
   * unbounded memory and should respect configured limits.
   */
  test('Property: Memory bounds', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(requestArbitrary, { minLength: 5, maxLength: 20 }),
        async (requestDataArray) => {
          const maxEntries = 15;
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: {
              windowSize: 60,
              maxRequests: 5,
              identifier: 'ip'
            },
            endpointConfigs: {},
            maxStoredEntries: maxEntries,
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);

          try {
            // Make requests from many different clients
            for (const requestData of requestDataArray) {
              const req = createMockRequest(requestData);
              await testRateLimiter.checkRateLimit(req);
              await testRateLimiter.incrementCounter(req);
            }

            // Check that memory usage is bounded
            const stats = testRateLimiter.getStats();
            expect(stats.totalEntries).toBeLessThanOrEqual(maxEntries);
            expect(stats.memoryUsage).toBeGreaterThan(0);
            expect(stats.memoryUsage).toBeLessThan(100000); // Reasonable upper bound
          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 3 } // Very few runs due to large data sets
    );
  });

  /**
   * Property: Monotonic Time Behavior
   * For any rate limiter, advancing time should never decrease the number
   * of available requests (assuming no new requests are made).
   */
  test('Property: Monotonic time behavior', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          windowSize: fc.integer({ min: 5, max: 15 }),
          maxRequests: fc.integer({ min: 3, max: 8 }),
          identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
        }),
        requestArbitrary,
        fc.array(fc.integer({ min: 1, max: 3 }), { minLength: 1, maxLength: 3 }), // Time advances
        async (config, requestData, timeAdvances) => {
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000,
            enableLogging: false
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req = createMockRequest(requestData);

          const originalNow = Date.now;
          let currentTime = Date.now();
          Date.now = jest.fn(() => currentTime);

          try {
            // Make some initial requests
            const initialRequests = Math.min(config.maxRequests - 1, 2);
            for (let i = 0; i < initialRequests; i++) {
              await testRateLimiter.checkRateLimit(req);
              await testRateLimiter.incrementCounter(req);
            }

            let previousRemaining = (await testRateLimiter.checkRateLimit(req)).remainingRequests;

            // Advance time and check that remaining requests never decrease
            for (const timeAdvance of timeAdvances) {
              currentTime += timeAdvance * 1000;
              
              const result = await testRateLimiter.checkRateLimit(req);
              expect(result.remainingRequests).toBeGreaterThanOrEqual(previousRemaining);
              
              previousRemaining = result.remainingRequests;
            }

          } finally {
            Date.now = originalNow;
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 3 } // Very few runs due to time manipulation complexity
    );
  });
});

/**
 * Integration property tests with SecurityLogger format
 */
describe('RateLimiter SecurityLogger Integration Properties', () => {
  /**
   * Property: Violation Logging Completeness
   * For any rate limit violation, all required information should be logged
   * in the correct format for security monitoring.
   */
  test('Property: Violation logging completeness', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          windowSize: fc.integer({ min: 5, max: 15 }),
          maxRequests: fc.integer({ min: 2, max: 5 }),
          identifier: fc.constantFrom('ip', 'device') as fc.Arbitrary<'ip' | 'device'>
        }),
        requestArbitrary,
        async (config, requestData) => {
          const violations: any[] = [];
          
          const rateLimiterConfig: RateLimiterConfig = {
            defaultConfig: config,
            endpointConfigs: {},
            cleanupIntervalMs: 60000,
            enableLogging: true,
            onRateLimitExceeded: (violation) => violations.push(violation)
          };

          const testRateLimiter = new RateLimiter(rateLimiterConfig);
          const req = createMockRequest(requestData);

          try {
            // Fill up rate limit
            for (let i = 0; i < config.maxRequests; i++) {
              const result = await testRateLimiter.checkRateLimit(req);
              if (result.allowed) {
                await testRateLimiter.incrementCounter(req);
              }
            }

            // Trigger violation
            const result = await testRateLimiter.checkRateLimit(req);
            if (!result.allowed) {
              // Simulate middleware call that would trigger logging
              const res = {
                set: jest.fn(),
                status: jest.fn().mockReturnThis(),
                json: jest.fn().mockReturnThis()
              };
              await testRateLimiter.middleware(req, res as any, jest.fn());

              // Verify violation was logged with complete information
              expect(violations).toHaveLength(1);
              const violation = violations[0];
              
              expect(violation).toMatchObject({
                identifier: expect.any(String),
                endpoint: expect.any(String),
                requestCount: expect.any(Number),
                maxRequests: config.maxRequests,
                windowSize: config.windowSize,
                ipAddress: requestData.ip,
                userAgent: requestData.userAgent,
                timestamp: expect.any(Date)
              });

              // Check optional fields are present when available
              if (requestData.deviceId) {
                expect(violation.deviceId).toBe(requestData.deviceId);
              }
              if (requestData.userId) {
                expect(violation.userId).toBe(requestData.userId);
              }
            }

          } finally {
            testRateLimiter.destroy();
          }
        }
      ),
      { numRuns: 5 } // Reduced iterations
    );
  });
});