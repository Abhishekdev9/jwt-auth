/**
 * Property-based tests for TimestampValidator class
 * Tests universal properties that should hold across all inputs
 */

import * as fc from 'fast-check';
import { TimestampValidator, TimestampViolationEvent } from '../../validators/TimestampValidator';

describe('TimestampValidator Property Tests', () => {
  let timestampValidator: TimestampValidator;
  let violations: TimestampViolationEvent[];

  beforeEach(() => {
    violations = [];
    const logger = (event: TimestampViolationEvent) => {
      violations.push(event);
    };
    timestampValidator = new TimestampValidator(logger);
  });

  afterEach(() => {
    violations.length = 0;
  });

  describe('Property 12: Timestamp Tolerance Validation', () => {
    /**
     * **Validates: Requirements 4.1, 4.3**
     * For any request timestamp, it should be within ±30 seconds of server time,
     * and requests with timestamps outside this window should be rejected.
     */
    it('should enforce ±30 second tolerance consistently', async () => {
      await fc.assert(
        fc.property(
          fc.integer({ min: -60000, max: 60000 }), // Time differences from -60s to +60s
          (timeDifferenceMs) => {
            const serverTime = Date.now();
            const testTimestamp = serverTime + timeDifferenceMs;
            
            // Mock server time to be consistent
            jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
            
            const result = timestampValidator.validateTimestamp(testTimestamp);
            const absoluteDifference = Math.abs(timeDifferenceMs);
            const tolerance = timestampValidator.getTolerance(); // 30000ms
            
            if (absoluteDifference <= tolerance) {
              // Should be valid if within tolerance
              expect(result.isValid).toBe(true);
              expect(result.isViolation).toBe(false);
              expect(result.timeDifference).toBe(absoluteDifference);
            } else {
              // Should be invalid if outside tolerance
              expect(result.isValid).toBe(false);
              expect(result.isViolation).toBe(true);
              expect(result.timeDifference).toBe(absoluteDifference);
              expect(result.reason).toContain('Timestamp outside acceptable window');
            }
            
            // Server time should always be returned
            expect(result.serverTime).toBe(serverTime);
            
            // Restore mock
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 20 }
      );
    });

    it('should use server time as authoritative source', async () => {
      await fc.assert(
        fc.property(
          fc.integer({ min: 1000000000000, max: 9999999999999 }), // Valid timestamp range
          (clientTimestamp) => {
            // Server time should always be the authority, regardless of client timestamp
            const serverTimeBefore = timestampValidator.getServerTime();
            const result = timestampValidator.validateTimestamp(clientTimestamp);
            const serverTimeAfter = timestampValidator.getServerTime();
            
            // Server time in result should be close to actual server time
            expect(result.serverTime).toBeGreaterThanOrEqual(serverTimeBefore);
            expect(result.serverTime).toBeLessThanOrEqual(serverTimeAfter);
            
            // Time difference should be calculated against server time
            const expectedDifference = Math.abs(clientTimestamp - result.serverTime);
            expect(result.timeDifference).toBeCloseTo(expectedDifference, -2);
          }
        ),
        { numRuns: 10 }
      );
    });
  });

  describe('Property: Timestamp Format Validation', () => {
    /**
     * For any input, format validation should consistently identify valid timestamps
     */
    it('should validate timestamp format consistently', async () => {
      await fc.assert(
        fc.property(
          fc.anything(),
          (input) => {
            const isValidFormat = timestampValidator.validateTimestampFormat(input);
            
            if (typeof input === 'number' && !isNaN(input) && input > 0) {
              const now = Date.now();
              const oneYearMs = 365 * 24 * 60 * 60 * 1000;
              
              if (input >= now - oneYearMs && input <= now + oneYearMs) {
                // Should be valid if it's a positive number within reasonable bounds
                expect(isValidFormat).toBe(true);
              } else {
                // Should be invalid if outside reasonable bounds
                expect(isValidFormat).toBe(false);
              }
            } else {
              // Should be invalid for non-numbers, NaN, or non-positive numbers
              expect(isValidFormat).toBe(false);
            }
          }
        ),
        { numRuns: 15 }
      );
    });

    it('should handle valid timestamp numbers consistently', async () => {
      await fc.assert(
        fc.property(
          fc.integer({ min: Date.now() - 100000, max: Date.now() + 100000 }), // Recent timestamps
          (timestamp) => {
            const isValidFormat = timestampValidator.validateTimestampFormat(timestamp);
            
            // All recent positive timestamps should have valid format
            expect(isValidFormat).toBe(true);
            
            // Comprehensive validation should proceed to tolerance check
            const result = timestampValidator.validateTimestampComprehensive(timestamp);
            expect(result.reason).not.toBe('Invalid timestamp format');
          }
        ),
        { numRuns: 10 }
      );
    });
  });

  describe('Property: Violation Detection and Logging', () => {
    /**
     * For any timestamp violation, it should be consistently detected and logged
     */
    it('should detect and log all violations consistently', async () => {
      await fc.assert(
        fc.property(
          fc.record({
            timeDifference: fc.integer({ min: 31000, max: 120000 }), // Outside ±30s tolerance
            deviceId: fc.string({ minLength: 1, maxLength: 20 }),
            ipAddress: fc.ipV4(),
            userAgent: fc.string({ minLength: 1, maxLength: 50 })
          }),
          (testData) => {
            violations.length = 0; // Clear previous violations
            
            const serverTime = Date.now();
            const violatingTimestamp = serverTime + testData.timeDifference; // Always in future and outside tolerance
            
            // Mock server time for consistency
            jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
            
            const result = timestampValidator.validateTimestamp(
              violatingTimestamp,
              testData.deviceId,
              testData.ipAddress,
              testData.userAgent
            );
            
            // Should detect violation
            expect(result.isValid).toBe(false);
            expect(result.isViolation).toBe(true);
            expect(result.reason).toContain('Timestamp outside acceptable window');
            
            // Should log violation
            expect(violations).toHaveLength(1);
            const violation = violations[0];
            if (violation) {
              expect(violation.timestamp).toBe(violatingTimestamp);
              expect(violation.serverTime).toBe(serverTime);
              expect(violation.deviceId).toBe(testData.deviceId);
              expect(violation.ipAddress).toBe(testData.ipAddress);
              expect(violation.userAgent).toBe(testData.userAgent);
              expect(violation.violationType).toBe('too_late');
              expect(violation.detectedAt).toBeInstanceOf(Date);
            }
            
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 5 }
      );
    });

    it('should distinguish between early and late violations', async () => {
      await fc.assert(
        fc.property(
          fc.record({
            isEarly: fc.boolean(),
            excessTime: fc.integer({ min: 1000, max: 60000 }) // 1-60 seconds beyond tolerance
          }),
          (testData) => {
            violations.length = 0;
            
            const serverTime = Date.now();
            const tolerance = timestampValidator.getTolerance();
            const violatingTimestamp = testData.isEarly 
              ? serverTime - tolerance - testData.excessTime  // Too early
              : serverTime + tolerance + testData.excessTime; // Too late
            
            jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
            
            const result = timestampValidator.validateTimestamp(violatingTimestamp);
            
            expect(result.isValid).toBe(false);
            expect(result.isViolation).toBe(true);
            
            // Check violation type matches expectation
            expect(violations).toHaveLength(1);
            const expectedType = testData.isEarly ? 'too_early' : 'too_late';
            expect(violations[0]?.violationType).toBe(expectedType);
            expect(result.reason).toContain(expectedType);
            
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 8 }
      );
    });
  });

  describe('Property: Time Difference Calculations', () => {
    /**
     * For any timestamp, time difference calculations should be mathematically correct
     */
    it('should calculate time differences accurately', async () => {
      await fc.assert(
        fc.property(
          fc.record({
            serverTime: fc.integer({ min: 1000000000000, max: 9999999999999 }),
            clientTime: fc.integer({ min: 1000000000000, max: 9999999999999 })
          }),
          (testData) => {
            // Mock server time for consistency
            jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(testData.serverTime);
            
            const result = timestampValidator.validateTimestamp(testData.clientTime);
            const expectedDifference = Math.abs(testData.clientTime - testData.serverTime);
            
            // Time difference should be mathematically correct
            expect(result.timeDifference).toBe(expectedDifference);
            expect(result.serverTime).toBe(testData.serverTime);
            
            // Test individual calculation methods
            const calculatedDiff = timestampValidator.getTimeDifference(testData.clientTime);
            const expectedSignedDiff = testData.clientTime - testData.serverTime;
            expect(calculatedDiff).toBe(expectedSignedDiff);
            
            const absoluteDiff = timestampValidator.getAbsoluteTimeDifference(testData.clientTime);
            expect(absoluteDiff).toBe(expectedDifference);
            
            // Test future/past detection
            const isFuture = timestampValidator.isTimestampInFuture(testData.clientTime);
            const isPast = timestampValidator.isTimestampInPast(testData.clientTime);
            
            if (testData.clientTime > testData.serverTime) {
              expect(isFuture).toBe(true);
              expect(isPast).toBe(false);
            } else if (testData.clientTime < testData.serverTime) {
              expect(isFuture).toBe(false);
              expect(isPast).toBe(true);
            } else {
              expect(isFuture).toBe(false);
              expect(isPast).toBe(false);
            }
            
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 10 }
      );
    });
  });

  describe('Property: Tolerance Boundary Behavior', () => {
    /**
     * For timestamps exactly at tolerance boundaries, behavior should be consistent
     */
    it('should handle tolerance boundaries consistently', async () => {
      await fc.assert(
        fc.property(
          fc.record({
            serverTime: fc.integer({ min: 1000000000000, max: 9999999999999 }),
            isPositive: fc.boolean()
          }),
          (testData) => {
            jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(testData.serverTime);
            
            const tolerance = timestampValidator.getTolerance();
            const boundaryTimestamp = testData.isPositive 
              ? testData.serverTime + tolerance  // +30s boundary
              : testData.serverTime - tolerance; // -30s boundary
            
            const result = timestampValidator.validateTimestamp(boundaryTimestamp);
            
            // Exactly at boundary should be valid (inclusive)
            expect(result.isValid).toBe(true);
            expect(result.isViolation).toBe(false);
            expect(result.timeDifference).toBe(tolerance);
            
            // Just outside boundary should be invalid
            const outsideBoundary = testData.isPositive 
              ? boundaryTimestamp + 1
              : boundaryTimestamp - 1;
            
            const outsideResult = timestampValidator.validateTimestamp(outsideBoundary);
            expect(outsideResult.isValid).toBe(false);
            expect(outsideResult.isViolation).toBe(true);
            
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 8 }
      );
    });
  });

  describe('Property: Multiple Timestamp Validation Consistency', () => {
    /**
     * For any array of timestamps, validation results should be consistent with individual validations
     */
    it('should validate multiple timestamps consistently', async () => {
      await fc.assert(
        fc.property(
          fc.array(
            fc.integer({ min: Date.now() - 60000, max: Date.now() + 60000 }),
            { minLength: 1, maxLength: 10 }
          ),
          (timestamps) => {
            const serverTime = Date.now();
            jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
            
            // Validate individually
            const individualResults = timestamps.map(ts => 
              timestampValidator.validateTimestamp(ts)
            );
            
            // Validate as batch
            const batchResult = timestampValidator.validateMultipleTimestamps(timestamps);
            
            // Results should match
            expect(batchResult.results).toHaveLength(timestamps.length);
            expect(batchResult.summary.total).toBe(timestamps.length);
            
            let expectedValid = 0;
            let expectedViolations = 0;
            let totalTimeDiff = 0;
            
            for (let i = 0; i < timestamps.length; i++) {
              const individual = individualResults[i];
              const batch = batchResult.results[i];
              
              if (individual && batch) {
                // Individual and batch results should match
                expect(batch.isValid).toBe(individual.isValid);
                expect(batch.isViolation).toBe(individual.isViolation);
                expect(batch.timeDifference).toBe(individual.timeDifference);
                
                if (individual.isValid) expectedValid++;
                if (individual.isViolation) expectedViolations++;
                totalTimeDiff += individual.timeDifference;
              }
            }
            
            // Summary should be accurate
            expect(batchResult.summary.valid).toBe(expectedValid);
            expect(batchResult.summary.violations).toBe(expectedViolations);
            expect(batchResult.summary.averageTimeDifference).toBeCloseTo(
              totalTimeDiff / timestamps.length, 
              -1
            );
            
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 5 }
      );
    });
  });

  describe('Property: Error Handling Consistency', () => {
    /**
     * For any error condition, the validator should fail securely and consistently
     */
    it('should handle errors consistently without exposing internals', async () => {
      await fc.assert(
        fc.property(
          fc.integer({ min: 1000000000000, max: 9999999999999 }),
          (timestamp) => {
            // Mock getServerTime to throw error
            jest.spyOn(timestampValidator, 'getServerTime').mockImplementation(() => {
              throw new Error('Simulated server error');
            });
            
            const result = timestampValidator.validateTimestamp(timestamp);
            
            // Should fail securely
            expect(result.isValid).toBe(false);
            expect(result.isViolation).toBe(false);
            expect(result.reason).toBe('Internal validation error');
            expect(typeof result.serverTime).toBe('number'); // Should still provide a server time
            expect(result.timeDifference).toBe(0);
            
            jest.restoreAllMocks();
          }
        ),
        { numRuns: 5 }
      );
    });
  });
});