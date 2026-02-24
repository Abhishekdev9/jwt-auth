/**
 * TimestampValidator - Validates request timestamps within acceptable tolerance
 * 
 * This class provides timestamp validation with ±30 second tolerance, server time
 * authority enforcement, and timestamp violation detection. It implements the
 * security requirements for temporal controls to prevent timing attacks.
 */

export interface TimestampValidationResult {
  isValid: boolean;
  isViolation: boolean;
  reason?: string;
  serverTime: number;
  timeDifference: number;
}

export interface TimestampViolationEvent {
  timestamp: number;
  serverTime: number;
  timeDifference: number;
  deviceId?: string | undefined;
  ipAddress?: string | undefined;
  userAgent?: string | undefined;
  violationType: 'too_early' | 'too_late' | 'invalid_format';
  detectedAt: Date;
}

export class TimestampValidator {
  private readonly TOLERANCE_MS = 30 * 1000; // ±30 seconds in milliseconds

  constructor(
    private logger?: (event: TimestampViolationEvent) => void
  ) {}

  /**
   * Validate a timestamp against server time with ±30 second tolerance
   * This is the main method for timestamp validation during request processing
   */
  validateTimestamp(
    timestamp: number,
    deviceId?: string,
    ipAddress?: string,
    userAgent?: string
  ): TimestampValidationResult {
    try {
      // Get authoritative server time
      const serverTime = this.getServerTime();
      const timeDifference = Math.abs(timestamp - serverTime);

      // Check if timestamp is within acceptable tolerance
      const isWithinTolerance = this.isWithinTolerance(timestamp, this.TOLERANCE_MS);

      if (!isWithinTolerance) {
        // This is a timestamp violation
        const violationType: 'too_early' | 'too_late' = timestamp < serverTime ? 'too_early' : 'too_late';
        
        const violationEvent: TimestampViolationEvent = {
          timestamp,
          serverTime,
          timeDifference,
          deviceId,
          ipAddress,
          userAgent,
          violationType,
          detectedAt: new Date()
        };

        // Log the timestamp violation
        if (this.logger) {
          this.logger(violationEvent);
        }

        return {
          isValid: false,
          isViolation: true,
          reason: `Timestamp outside acceptable window (${violationType})`,
          serverTime,
          timeDifference
        };
      }

      return {
        isValid: true,
        isViolation: false,
        serverTime,
        timeDifference
      };

    } catch (error) {
      // Log error but don't expose internal details
      console.error('TimestampValidator validation error:', error);

      return {
        isValid: false,
        isViolation: false,
        reason: 'Internal validation error',
        serverTime: Date.now(), // Use Date.now() directly as fallback
        timeDifference: 0
      };
    }
  }

  /**
   * Get the current server time as the authoritative time source
   * Uses server time to prevent client time manipulation attacks
   */
  getServerTime(): number {
    return Date.now();
  }

  /**
   * Check if a timestamp is within the specified tolerance of server time
   * @param timestamp - The timestamp to validate (in milliseconds)
   * @param tolerance - The tolerance in milliseconds (default: 30 seconds)
   */
  isWithinTolerance(timestamp: number, tolerance: number = this.TOLERANCE_MS): boolean {
    const serverTime = this.getServerTime();
    const timeDifference = Math.abs(timestamp - serverTime);
    return timeDifference <= tolerance;
  }

  /**
   * Validate timestamp format and range
   * Ensures timestamp is a valid number and within reasonable bounds
   */
  validateTimestampFormat(timestamp: any): boolean {
    // Check if timestamp is a number
    if (typeof timestamp !== 'number' || isNaN(timestamp)) {
      return false;
    }

    // Check if timestamp is positive
    if (timestamp <= 0) {
      return false;
    }

    // Check if timestamp is within reasonable bounds (not too far in past/future)
    const now = Date.now();
    const oneYearMs = 365 * 24 * 60 * 60 * 1000;
    
    // Timestamp should be within 1 year of current time (very generous bounds)
    if (timestamp < now - oneYearMs || timestamp > now + oneYearMs) {
      return false;
    }

    return true;
  }

  /**
   * Create a comprehensive timestamp validation that includes format checking
   */
  validateTimestampComprehensive(
    timestamp: any,
    deviceId?: string,
    ipAddress?: string,
    userAgent?: string
  ): TimestampValidationResult {
    // First check format
    if (!this.validateTimestampFormat(timestamp)) {
      const violationEvent: TimestampViolationEvent = {
        timestamp: typeof timestamp === 'number' ? timestamp : 0,
        serverTime: this.getServerTime(),
        timeDifference: 0,
        deviceId,
        ipAddress,
        userAgent,
        violationType: 'invalid_format',
        detectedAt: new Date()
      };

      // Log the format violation
      if (this.logger) {
        this.logger(violationEvent);
      }

      return {
        isValid: false,
        isViolation: true,
        reason: 'Invalid timestamp format',
        serverTime: Date.now(), // Use Date.now() directly as fallback
        timeDifference: 0
      };
    }

    // Then check tolerance
    return this.validateTimestamp(timestamp, deviceId, ipAddress, userAgent);
  }

  /**
   * Get the configured tolerance in milliseconds
   */
  getTolerance(): number {
    return this.TOLERANCE_MS;
  }

  /**
   * Get the configured tolerance in seconds
   */
  getToleranceSeconds(): number {
    return this.TOLERANCE_MS / 1000;
  }

  /**
   * Calculate time difference between timestamp and server time
   */
  getTimeDifference(timestamp: number): number {
    const serverTime = this.getServerTime();
    return timestamp - serverTime; // Positive if timestamp is in future, negative if in past
  }

  /**
   * Get absolute time difference between timestamp and server time
   */
  getAbsoluteTimeDifference(timestamp: number): number {
    return Math.abs(this.getTimeDifference(timestamp));
  }

  /**
   * Check if a timestamp is in the future relative to server time
   */
  isTimestampInFuture(timestamp: number): boolean {
    return timestamp > this.getServerTime();
  }

  /**
   * Check if a timestamp is in the past relative to server time
   */
  isTimestampInPast(timestamp: number): boolean {
    return timestamp < this.getServerTime();
  }

  /**
   * Get timestamp validation statistics for monitoring
   */
  getValidationStats(timestamps: number[]): {
    total: number;
    valid: number;
    invalid: number;
    averageTimeDifference: number;
    maxTimeDifference: number;
    minTimeDifference: number;
  } {
    if (timestamps.length === 0) {
      return {
        total: 0,
        valid: 0,
        invalid: 0,
        averageTimeDifference: 0,
        maxTimeDifference: 0,
        minTimeDifference: 0
      };
    }

    const serverTime = this.getServerTime();
    let validCount = 0;
    let invalidCount = 0;
    const timeDifferences: number[] = [];

    for (const timestamp of timestamps) {
      const timeDiff = Math.abs(timestamp - serverTime);
      timeDifferences.push(timeDiff);

      if (this.isWithinTolerance(timestamp)) {
        validCount++;
      } else {
        invalidCount++;
      }
    }

    const averageTimeDifference = timeDifferences.reduce((sum, diff) => sum + diff, 0) / timeDifferences.length;
    const maxTimeDifference = Math.max(...timeDifferences);
    const minTimeDifference = Math.min(...timeDifferences);

    return {
      total: timestamps.length,
      valid: validCount,
      invalid: invalidCount,
      averageTimeDifference,
      maxTimeDifference,
      minTimeDifference
    };
  }

  /**
   * Create a timestamp that is guaranteed to be valid (for testing purposes)
   */
  createValidTimestamp(): number {
    return this.getServerTime();
  }

  /**
   * Create a timestamp that is outside the tolerance window (for testing purposes)
   */
  createInvalidTimestamp(type: 'too_early' | 'too_late' = 'too_late'): number {
    const serverTime = this.getServerTime();
    const offset = this.TOLERANCE_MS + 1000; // 1 second beyond tolerance

    return type === 'too_early' ? serverTime - offset : serverTime + offset;
  }

  /**
   * Validate multiple timestamps and return summary results
   */
  validateMultipleTimestamps(
    timestamps: number[],
    deviceId?: string,
    ipAddress?: string,
    userAgent?: string
  ): {
    results: TimestampValidationResult[];
    summary: {
      total: number;
      valid: number;
      violations: number;
      averageTimeDifference: number;
    };
  } {
    const results = timestamps.map(timestamp => 
      this.validateTimestamp(timestamp, deviceId, ipAddress, userAgent)
    );

    const validCount = results.filter(r => r.isValid).length;
    const violationCount = results.filter(r => r.isViolation).length;
    const averageTimeDifference = results.length > 0 
      ? results.reduce((sum, r) => sum + r.timeDifference, 0) / results.length
      : 0;

    return {
      results,
      summary: {
        total: timestamps.length,
        valid: validCount,
        violations: violationCount,
        averageTimeDifference
      }
    };
  }
}