/**
 * Unit tests for TimestampValidator class
 * Tests timestamp validation, tolerance enforcement, and violation detection
 */

import { TimestampValidator, TimestampViolationEvent } from '../../validators/TimestampValidator';

describe('TimestampValidator', () => {
  let timestampValidator: TimestampValidator;
  let mockLogger: jest.Mock<void, [TimestampViolationEvent]>;

  beforeEach(() => {
    mockLogger = jest.fn();
    timestampValidator = new TimestampValidator(mockLogger);
  });

  afterEach(() => {
    jest.clearAllMocks();
  });

  describe('validateTimestamp', () => {
    it('should validate a current timestamp successfully', () => {
      const currentTime = Date.now();
      const deviceId = 'device-123';
      const ipAddress = '192.168.1.1';
      const userAgent = 'test-agent';
      
      const result = timestampValidator.validateTimestamp(currentTime, deviceId, ipAddress, userAgent);
      
      expect(result.isValid).toBe(true);
      expect(result.isViolation).toBe(false);
      expect(result.reason).toBeUndefined();
      expect(result.serverTime).toBeCloseTo(currentTime, -2); // Within 100ms
      expect(result.timeDifference).toBeLessThan(1000); // Less than 1 second difference
      expect(mockLogger).not.toHaveBeenCalled();
    });

    it('should validate timestamp within tolerance window', () => {
      const serverTime = Date.now();
      const timestampWithinTolerance = serverTime - 25000; // 25 seconds ago (within ±30s)
      
      const result = timestampValidator.validateTimestamp(timestampWithinTolerance);
      
      expect(result.isValid).toBe(true);
      expect(result.isViolation).toBe(false);
      expect(result.timeDifference).toBeCloseTo(25000, -2);
    });

    it('should detect timestamp violation when too early', () => {
      const serverTime = Date.now();
      const tooEarlyTimestamp = serverTime - 35000; // 35 seconds ago (outside ±30s)
      const deviceId = 'device-123';
      const ipAddress = '192.168.1.1';
      const userAgent = 'test-agent';
      
      const result = timestampValidator.validateTimestamp(tooEarlyTimestamp, deviceId, ipAddress, userAgent);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      expect(result.reason).toBe('Timestamp outside acceptable window (too_early)');
      expect(result.timeDifference).toBeCloseTo(35000, -2);
      
      // Logger should be called for timestamp violation
      expect(mockLogger).toHaveBeenCalledWith({
        timestamp: tooEarlyTimestamp,
        serverTime: expect.any(Number),
        timeDifference: expect.any(Number),
        deviceId,
        ipAddress,
        userAgent,
        violationType: 'too_early',
        detectedAt: expect.any(Date)
      });
    });

    it('should detect timestamp violation when too late', () => {
      const serverTime = Date.now();
      const tooLateTimestamp = serverTime + 35000; // 35 seconds in future (outside ±30s)
      
      const result = timestampValidator.validateTimestamp(tooLateTimestamp);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      expect(result.reason).toBe('Timestamp outside acceptable window (too_late)');
      expect(result.timeDifference).toBeCloseTo(35000, -2);
      
      // Logger should be called for timestamp violation
      expect(mockLogger).toHaveBeenCalledWith(expect.objectContaining({
        violationType: 'too_late'
      }));
    });

    it('should handle validation without optional parameters', () => {
      const currentTime = Date.now();
      
      const result = timestampValidator.validateTimestamp(currentTime);
      
      expect(result.isValid).toBe(true);
      expect(result.isViolation).toBe(false);
    });

    it('should handle internal errors gracefully', () => {
      // Mock getServerTime to throw error
      jest.spyOn(timestampValidator, 'getServerTime').mockImplementation(() => {
        throw new Error('Server time error');
      });
      
      const result = timestampValidator.validateTimestamp(Date.now());
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(false);
      expect(result.reason).toBe('Internal validation error');
    });
  });

  describe('getServerTime', () => {
    it('should return current server time', () => {
      const beforeTime = Date.now();
      const serverTime = timestampValidator.getServerTime();
      const afterTime = Date.now();
      
      expect(serverTime).toBeGreaterThanOrEqual(beforeTime);
      expect(serverTime).toBeLessThanOrEqual(afterTime);
    });

    it('should return consistent time within short intervals', () => {
      const time1 = timestampValidator.getServerTime();
      const time2 = timestampValidator.getServerTime();
      
      expect(Math.abs(time2 - time1)).toBeLessThan(10); // Within 10ms
    });
  });

  describe('isWithinTolerance', () => {
    it('should return true for timestamp within default tolerance', () => {
      const serverTime = Date.now();
      const timestampWithinTolerance = serverTime - 20000; // 20 seconds ago
      
      const isWithin = timestampValidator.isWithinTolerance(timestampWithinTolerance);
      
      expect(isWithin).toBe(true);
    });

    it('should return false for timestamp outside default tolerance', () => {
      const serverTime = Date.now();
      const timestampOutsideTolerance = serverTime - 35000; // 35 seconds ago
      
      const isWithin = timestampValidator.isWithinTolerance(timestampOutsideTolerance);
      
      expect(isWithin).toBe(false);
    });

    it('should respect custom tolerance parameter', () => {
      const serverTime = Date.now();
      const timestamp = serverTime - 45000; // 45 seconds ago
      const customTolerance = 60000; // 60 seconds
      
      const isWithinCustom = timestampValidator.isWithinTolerance(timestamp, customTolerance);
      const isWithinDefault = timestampValidator.isWithinTolerance(timestamp);
      
      expect(isWithinCustom).toBe(true);
      expect(isWithinDefault).toBe(false);
    });

    it('should handle exact tolerance boundary', () => {
      const serverTime = Date.now();
      const exactBoundary = serverTime - 30000; // Exactly 30 seconds ago
      
      const isWithin = timestampValidator.isWithinTolerance(exactBoundary);
      
      expect(isWithin).toBe(true); // Should be inclusive
    });
  });

  describe('validateTimestampFormat', () => {
    it('should validate correct timestamp format', () => {
      const validTimestamp = Date.now();
      
      const isValid = timestampValidator.validateTimestampFormat(validTimestamp);
      
      expect(isValid).toBe(true);
    });

    it('should reject invalid timestamp formats', () => {
      const invalidTimestamps = [
        'not-a-number',
        null,
        undefined,
        NaN,
        -1,
        0,
        Date.now() + (365 * 24 * 60 * 60 * 1000) + 1000, // More than 1 year in future
        Date.now() - (365 * 24 * 60 * 60 * 1000) - 1000  // More than 1 year in past
      ];
      
      invalidTimestamps.forEach(timestamp => {
        const isValid = timestampValidator.validateTimestampFormat(timestamp);
        expect(isValid).toBe(false);
      });
    });

    it('should accept timestamps within reasonable bounds', () => {
      const now = Date.now();
      const validTimestamps = [
        now,
        now - (30 * 24 * 60 * 60 * 1000), // 30 days ago
        now + (30 * 24 * 60 * 60 * 1000), // 30 days in future
        now - (364 * 24 * 60 * 60 * 1000), // Just under 1 year ago
        now + (364 * 24 * 60 * 60 * 1000)  // Just under 1 year in future
      ];
      
      validTimestamps.forEach(timestamp => {
        const isValid = timestampValidator.validateTimestampFormat(timestamp);
        expect(isValid).toBe(true);
      });
    });
  });

  describe('validateTimestampComprehensive', () => {
    it('should validate format and tolerance', () => {
      const validTimestamp = Date.now();
      
      const result = timestampValidator.validateTimestampComprehensive(validTimestamp);
      
      expect(result.isValid).toBe(true);
      expect(result.isViolation).toBe(false);
    });

    it('should reject invalid format', () => {
      const invalidTimestamp = 'invalid-format';
      const deviceId = 'device-123';
      
      const result = timestampValidator.validateTimestampComprehensive(invalidTimestamp, deviceId);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      expect(result.reason).toBe('Invalid timestamp format');
      
      // Logger should be called for format violation
      expect(mockLogger).toHaveBeenCalledWith(expect.objectContaining({
        violationType: 'invalid_format',
        deviceId
      }));
    });

    it('should detect tolerance violation with valid format', () => {
      const invalidTimestamp = Date.now() - 35000; // 35 seconds ago
      
      const result = timestampValidator.validateTimestampComprehensive(invalidTimestamp);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      expect(result.reason).toBe('Timestamp outside acceptable window (too_early)');
    });
  });

  describe('tolerance and configuration', () => {
    it('should return correct tolerance value', () => {
      const tolerance = timestampValidator.getTolerance();
      
      expect(tolerance).toBe(30 * 1000); // 30 seconds in milliseconds
    });

    it('should return correct tolerance in seconds', () => {
      const toleranceSeconds = timestampValidator.getToleranceSeconds();
      
      expect(toleranceSeconds).toBe(30);
    });
  });

  describe('time difference calculations', () => {
    it('should calculate time difference correctly', () => {
      const serverTime = Date.now();
      const pastTimestamp = serverTime - 10000; // 10 seconds ago
      const futureTimestamp = serverTime + 15000; // 15 seconds in future
      
      // Mock getServerTime to return consistent value
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      const pastDiff = timestampValidator.getTimeDifference(pastTimestamp);
      const futureDiff = timestampValidator.getTimeDifference(futureTimestamp);
      
      expect(pastDiff).toBe(-10000); // Negative for past
      expect(futureDiff).toBe(15000); // Positive for future
    });

    it('should calculate absolute time difference correctly', () => {
      const serverTime = Date.now();
      const pastTimestamp = serverTime - 10000;
      const futureTimestamp = serverTime + 15000;
      
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      const pastAbsDiff = timestampValidator.getAbsoluteTimeDifference(pastTimestamp);
      const futureAbsDiff = timestampValidator.getAbsoluteTimeDifference(futureTimestamp);
      
      expect(pastAbsDiff).toBe(10000);
      expect(futureAbsDiff).toBe(15000);
    });

    it('should detect future timestamps', () => {
      const serverTime = Date.now();
      const futureTimestamp = serverTime + 5000;
      const pastTimestamp = serverTime - 5000;
      
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      expect(timestampValidator.isTimestampInFuture(futureTimestamp)).toBe(true);
      expect(timestampValidator.isTimestampInFuture(pastTimestamp)).toBe(false);
    });

    it('should detect past timestamps', () => {
      const serverTime = Date.now();
      const futureTimestamp = serverTime + 5000;
      const pastTimestamp = serverTime - 5000;
      
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      expect(timestampValidator.isTimestampInPast(pastTimestamp)).toBe(true);
      expect(timestampValidator.isTimestampInPast(futureTimestamp)).toBe(false);
    });
  });

  describe('validation statistics', () => {
    it('should calculate validation stats correctly', () => {
      const serverTime = Date.now();
      const timestamps = [
        serverTime,           // valid
        serverTime - 20000,   // valid (20s ago)
        serverTime + 25000,   // valid (25s future)
        serverTime - 35000,   // invalid (35s ago)
        serverTime + 40000    // invalid (40s future)
      ];
      
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      const stats = timestampValidator.getValidationStats(timestamps);
      
      expect(stats.total).toBe(5);
      expect(stats.valid).toBe(3);
      expect(stats.invalid).toBe(2);
      expect(stats.averageTimeDifference).toBeCloseTo(24000, -2); // Average of [0, 20000, 25000, 35000, 40000]
      expect(stats.maxTimeDifference).toBe(40000);
      expect(stats.minTimeDifference).toBe(0);
    });

    it('should handle empty timestamp array', () => {
      const stats = timestampValidator.getValidationStats([]);
      
      expect(stats.total).toBe(0);
      expect(stats.valid).toBe(0);
      expect(stats.invalid).toBe(0);
      expect(stats.averageTimeDifference).toBe(0);
      expect(stats.maxTimeDifference).toBe(0);
      expect(stats.minTimeDifference).toBe(0);
    });
  });

  describe('test utilities', () => {
    it('should create valid timestamp', () => {
      const validTimestamp = timestampValidator.createValidTimestamp();
      
      const result = timestampValidator.validateTimestamp(validTimestamp);
      
      expect(result.isValid).toBe(true);
      expect(result.isViolation).toBe(false);
    });

    it('should create invalid timestamp (too early)', () => {
      const invalidTimestamp = timestampValidator.createInvalidTimestamp('too_early');
      
      const result = timestampValidator.validateTimestamp(invalidTimestamp);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      expect(result.reason).toBe('Timestamp outside acceptable window (too_early)');
    });

    it('should create invalid timestamp (too late)', () => {
      const invalidTimestamp = timestampValidator.createInvalidTimestamp('too_late');
      
      const result = timestampValidator.validateTimestamp(invalidTimestamp);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      expect(result.reason).toBe('Timestamp outside acceptable window (too_late)');
    });
  });

  describe('multiple timestamp validation', () => {
    it('should validate multiple timestamps and return summary', () => {
      const serverTime = Date.now();
      const timestamps = [
        serverTime,           // valid
        serverTime - 20000,   // valid
        serverTime - 35000,   // invalid
        serverTime + 40000    // invalid
      ];
      
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      const result = timestampValidator.validateMultipleTimestamps(timestamps, 'device-123');
      
      expect(result.results).toHaveLength(4);
      expect(result.summary.total).toBe(4);
      expect(result.summary.valid).toBe(2);
      expect(result.summary.violations).toBe(2);
      expect(result.summary.averageTimeDifference).toBeCloseTo(23750, -2); // Average of [0, 20000, 35000, 40000]
      
      // Check individual results
      expect(result.results[0]?.isValid).toBe(true);
      expect(result.results[1]?.isValid).toBe(true);
      expect(result.results[2]?.isValid).toBe(false);
      expect(result.results[3]?.isValid).toBe(false);
    });

    it('should handle empty timestamp array in multiple validation', () => {
      const result = timestampValidator.validateMultipleTimestamps([]);
      
      expect(result.results).toHaveLength(0);
      expect(result.summary.total).toBe(0);
      expect(result.summary.valid).toBe(0);
      expect(result.summary.violations).toBe(0);
      expect(result.summary.averageTimeDifference).toBe(0);
    });
  });

  describe('edge cases and error handling', () => {
    it('should work without logger', () => {
      const timestampValidatorNoLogger = new TimestampValidator();
      const invalidTimestamp = Date.now() - 35000;
      
      const result = timestampValidatorNoLogger.validateTimestamp(invalidTimestamp);
      
      expect(result.isValid).toBe(false);
      expect(result.isViolation).toBe(true);
      // Should not throw error even without logger
    });

    it('should handle boundary conditions correctly', () => {
      const serverTime = Date.now();
      const exactBoundaryPast = serverTime - 30000; // Exactly -30s
      const exactBoundaryFuture = serverTime + 30000; // Exactly +30s
      const justInsidePast = serverTime - 29999; // Just inside tolerance
      const justOutsidePast = serverTime - 30001; // Just outside tolerance
      
      jest.spyOn(timestampValidator, 'getServerTime').mockReturnValue(serverTime);
      
      expect(timestampValidator.validateTimestamp(exactBoundaryPast).isValid).toBe(true);
      expect(timestampValidator.validateTimestamp(exactBoundaryFuture).isValid).toBe(true);
      expect(timestampValidator.validateTimestamp(justInsidePast).isValid).toBe(true);
      expect(timestampValidator.validateTimestamp(justOutsidePast).isValid).toBe(false);
    });

    it('should handle extreme timestamp values', () => {
      const extremeTimestamps = [
        1, // Very early timestamp
        Number.MAX_SAFE_INTEGER, // Very large timestamp
        Date.now() - (2 * 365 * 24 * 60 * 60 * 1000) // 2 years ago
      ];
      
      extremeTimestamps.forEach(timestamp => {
        const formatValid = timestampValidator.validateTimestampFormat(timestamp);
        expect(typeof formatValid).toBe('boolean');
        
        if (formatValid) {
          const result = timestampValidator.validateTimestamp(timestamp);
          expect(result.isValid).toBeDefined();
          expect(result.isViolation).toBeDefined();
        }
      });
    });
  });
});