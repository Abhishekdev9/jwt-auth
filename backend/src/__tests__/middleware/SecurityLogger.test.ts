/**
 * SecurityLogger Unit Tests
 * 
 * Comprehensive unit tests for the SecurityLogger that verify:
 * - Comprehensive event logging with structured format
 * - Security violation detection and escalation
 * - Log entry categorization by severity
 * - Machine-readable format output
 * - Log filtering and statistics
 * - Configuration options and customization
 */

import { SecurityLogger, AuthEvent, SecurityViolation, RateLimitEvent, DeviceEvent } from '../../middleware/SecurityLogger';

describe('SecurityLogger', () => {
  let logger: SecurityLogger;
  let consoleSpy: jest.SpyInstance;

  beforeEach(() => {
    // Create fresh logger instance for each test
    logger = new SecurityLogger({
      enableConsoleLogging: true,
      enableStructuredLogging: true,
      logLevel: 'low'
    });

    // Spy on console.log to verify logging output
    consoleSpy = jest.spyOn(console, 'log').mockImplementation();
  });

  afterEach(() => {
    // Clean up console spy
    consoleSpy.mockRestore();
  });

  describe('Authentication Event Logging', () => {
    it('should log successful authentication attempts', () => {
      // Arrange
      const authEvent: AuthEvent = {
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        userId: 'user123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/test',
        method: 'POST',
        outcome: 'success'
      };

      // Act
      logger.logAuthenticationAttempt(authEvent);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries).toHaveLength(1);
      
      const entry = logEntries[0];
      expect(entry).toBeDefined();
      expect(entry!.eventType).toBe('auth_success');
      expect(entry!.deviceId).toBe('device123');
      expect(entry!.userId).toBe('user123');
      expect(entry!.ipAddress).toBe('192.168.1.1');
      expect(entry!.outcome).toBe('success');
      expect(entry!.severity).toBe('low');
      expect(entry!.correlationId).toBeDefined();
      expect(entry!.id).toBeDefined();
    });

    it('should log failed authentication attempts with appropriate severity', () => {
      // Arrange
      const authEvent: AuthEvent = {
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/test',
        method: 'POST',
        outcome: 'failure',
        failureReason: 'JWT token expired'
      };

      // Act
      logger.logAuthenticationAttempt(authEvent);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries).toHaveLength(1);
      
      const entry = logEntries[0];
      expect(entry!.eventType).toBe('auth_failure');
      expect(entry!.outcome).toBe('failure');
      expect(entry!.severity).toBe('medium');
      expect(entry!.details.failureReason).toBe('JWT token expired');
    });

    it('should assign high severity for signature-related failures', () => {
      // Arrange
      const authEvent: AuthEvent = {
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'failure',
        failureReason: 'Device signature verification failed'
      };

      // Act
      logger.logAuthenticationAttempt(authEvent);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries[0]!.severity).toBe('high');
    });
  });

  describe('Security Violation Logging', () => {
    it('should log security violations with detailed context', () => {
      // Arrange
      const violation: SecurityViolation = {
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        userId: 'user123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/test',
        method: 'POST',
        violationType: 'replay_attack',
        details: {
          nonce: 'duplicate-nonce-123',
          originalTimestamp: '2024-01-01T11:59:00Z'
        }
      };

      // Act
      logger.logSecurityViolation(violation);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries).toHaveLength(1);
      
      const entry = logEntries[0];
      expect(entry!.eventType).toBe('security_violation');
      expect(entry!.outcome).toBe('blocked');
      expect(entry!.severity).toBe('high'); // replay_attack should be high severity
      expect(entry!.details.violationType).toBe('replay_attack');
      expect(entry!.details.nonce).toBe('duplicate-nonce-123');
    });

    it('should assign appropriate severity based on violation type', () => {
      // Test different violation types and their expected severities
      const testCases = [
        { violationType: 'signature_failure' as const, expectedSeverity: 'high' as const },
        { violationType: 'replay_attack' as const, expectedSeverity: 'high' as const },
        { violationType: 'timestamp_violation' as const, expectedSeverity: 'medium' as const },
        { violationType: 'invalid_challenge' as const, expectedSeverity: 'medium' as const },
        { violationType: 'rate_limit_exceeded' as const, expectedSeverity: 'medium' as const }
      ];

      testCases.forEach(({ violationType, expectedSeverity }) => {
        // Arrange
        const violation: SecurityViolation = {
          timestamp: new Date(),
          ipAddress: '192.168.1.1',
          userAgent: 'Test-Agent/1.0',
          violationType,
          details: {}
        };

        // Act
        logger.logSecurityViolation(violation);

        // Assert
        const logEntries = logger.getLogEntries();
        const entry = logEntries[logEntries.length - 1]; // Get the last entry
        expect(entry!.severity).toBe(expectedSeverity);
      });
    });

    it('should respect custom severity when provided', () => {
      // Arrange
      const violation: SecurityViolation = {
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        violationType: 'timestamp_violation',
        details: {},
        severity: 'critical' // Override default severity
      };

      // Act
      logger.logSecurityViolation(violation);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries[0]!.severity).toBe('critical');
    });
  });

  describe('Rate Limiting Event Logging', () => {
    it('should log rate limit exceeded events', () => {
      // Arrange
      const rateLimitEvent: RateLimitEvent = {
        timestamp: new Date('2024-01-01T12:00:00Z'),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/auth/challenge',
        method: 'POST',
        requestCount: 15,
        windowSize: 60,
        retryAfter: 45,
        details: {
          windowType: 'sliding',
          clientId: 'client123'
        }
      };

      // Act
      logger.logRateLimitExceeded(rateLimitEvent);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries).toHaveLength(1);
      
      const entry = logEntries[0];
      expect(entry!.eventType).toBe('rate_limit');
      expect(entry!.outcome).toBe('blocked');
      expect(entry!.severity).toBe('medium');
      expect(entry!.details.requestCount).toBe(15);
      expect(entry!.details.windowSize).toBe(60);
      expect(entry!.details.retryAfter).toBe(45);
    });
  });

  describe('Device Registration Event Logging', () => {
    it('should log successful device registration', () => {
      // Arrange
      const deviceEvent: DeviceEvent = {
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        userId: 'user123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        eventType: 'registration',
        outcome: 'success',
        details: {
          keyAlgorithm: 'ECDSA-P256',
          keyFingerprint: 'sha256:abc123...'
        }
      };

      // Act
      logger.logDeviceRegistration(deviceEvent);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries).toHaveLength(1);
      
      const entry = logEntries[0];
      expect(entry!.eventType).toBe('device_registration');
      expect(entry!.outcome).toBe('success');
      expect(entry!.severity).toBe('low');
      expect(entry!.details.eventType).toBe('registration');
      expect(entry!.details.keyAlgorithm).toBe('ECDSA-P256');
    });

    it('should log failed device registration with medium severity', () => {
      // Arrange
      const deviceEvent: DeviceEvent = {
        timestamp: new Date(),
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        eventType: 'registration',
        outcome: 'failure',
        details: {
          error: 'Invalid public key format'
        }
      };

      // Act
      logger.logDeviceRegistration(deviceEvent);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries[0]!.severity).toBe('medium');
    });
  });

  describe('Generic Security Event Logging', () => {
    it('should handle auth_success events', () => {
      // Arrange
      const event = {
        type: 'auth_success' as const,
        timestamp: new Date(),
        deviceId: 'device123',
        userId: 'user123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/test',
        method: 'POST'
      };

      // Act
      logger.logSecurityEvent(event);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries[0]!.eventType).toBe('auth_success');
      expect(logEntries[0]!.outcome).toBe('success');
      expect(logEntries[0]!.severity).toBe('low');
    });

    it('should handle auth_failure events', () => {
      // Arrange
      const event = {
        type: 'auth_failure' as const,
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        error: 'JWT validation failed',
        errorType: 'jwt'
      };

      // Act
      logger.logSecurityEvent(event);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries[0]!.eventType).toBe('auth_failure');
      expect(logEntries[0]!.outcome).toBe('failure');
      expect(logEntries[0]!.details.error).toBe('JWT validation failed');
      expect(logEntries[0]!.details.errorType).toBe('jwt');
    });

    it('should handle security_violation events', () => {
      // Arrange
      const event = {
        type: 'security_violation' as const,
        timestamp: new Date(),
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        error: 'Replay attack detected',
        errorType: 'nonce',
        details: { nonce: 'duplicate-nonce' }
      };

      // Act
      logger.logSecurityEvent(event);

      // Assert
      const logEntries = logger.getLogEntries();
      expect(logEntries[0]!.eventType).toBe('security_violation');
      expect(logEntries[0]!.outcome).toBe('blocked');
      expect(logEntries[0]!.severity).toBe('medium'); // nonce violations are medium severity
    });
  });

  describe('Log Filtering and Querying', () => {
    beforeEach(() => {
      // Add sample log entries for filtering tests
      logger.logAuthenticationAttempt({
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });

      logger.logSecurityViolation({
        timestamp: new Date('2024-01-01T12:01:00Z'),
        deviceId: 'device456',
        ipAddress: '192.168.1.2',
        userAgent: 'Test-Agent/1.0',
        violationType: 'replay_attack',
        details: {}
      });

      logger.logRateLimitExceeded({
        timestamp: new Date('2024-01-01T12:02:00Z'),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/test',
        method: 'POST',
        requestCount: 10,
        windowSize: 60
      });
    });

    it('should filter log entries by event type', () => {
      // Act
      const authEntries = logger.getLogEntries({ eventType: 'auth_success' });
      const violationEntries = logger.getLogEntries({ eventType: 'security_violation' });

      // Assert
      expect(authEntries).toHaveLength(1);
      expect(authEntries[0]!.eventType).toBe('auth_success');
      expect(violationEntries).toHaveLength(1);
      expect(violationEntries[0]!.eventType).toBe('security_violation');
    });

    it('should filter log entries by severity', () => {
      // Act
      const lowSeverityEntries = logger.getLogEntries({ severity: 'low' });
      const highSeverityEntries = logger.getLogEntries({ severity: 'high' });

      // Assert
      expect(lowSeverityEntries).toHaveLength(1); // auth_success
      expect(highSeverityEntries).toHaveLength(1); // replay_attack
    });

    it('should filter log entries by device ID', () => {
      // Act
      const device123Entries = logger.getLogEntries({ deviceId: 'device123' });
      const device456Entries = logger.getLogEntries({ deviceId: 'device456' });

      // Assert
      expect(device123Entries).toHaveLength(1);
      expect(device456Entries).toHaveLength(1);
    });

    it('should filter log entries by IP address', () => {
      // Act
      const ip1Entries = logger.getLogEntries({ ipAddress: '192.168.1.1' });
      const ip2Entries = logger.getLogEntries({ ipAddress: '192.168.1.2' });

      // Assert
      expect(ip1Entries).toHaveLength(2); // auth_success and rate_limit
      expect(ip2Entries).toHaveLength(1); // security_violation
    });

    it('should filter log entries by timestamp', () => {
      // Act
      const recentEntries = logger.getLogEntries({ 
        since: new Date('2024-01-01T12:01:30Z') 
      });

      // Assert
      expect(recentEntries).toHaveLength(1); // Only the rate_limit entry
      expect(recentEntries[0]!.eventType).toBe('rate_limit');
    });

    it('should limit number of returned entries', () => {
      // Act
      const limitedEntries = logger.getLogEntries({ limit: 2 });

      // Assert
      expect(limitedEntries).toHaveLength(2);
    });

    it('should combine multiple filters', () => {
      // Act
      const filteredEntries = logger.getLogEntries({
        ipAddress: '192.168.1.1',
        severity: 'low'
      });

      // Assert
      expect(filteredEntries).toHaveLength(1); // Only auth_success matches both filters
      expect(filteredEntries[0]!.eventType).toBe('auth_success');
    });
  });

  describe('Security Statistics', () => {
    beforeEach(() => {
      // Add sample data for statistics tests
      const now = new Date();

      // Recent violation
      logger.logSecurityViolation({
        timestamp: now,
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        violationType: 'replay_attack',
        details: {}
      });

      // Old violation (should not count as recent)
      logger.logSecurityViolation({
        timestamp: new Date(now.getTime() - 2 * 60 * 60 * 1000), // 2 hours ago
        ipAddress: '192.168.1.2',
        userAgent: 'Test-Agent/1.0',
        violationType: 'signature_failure',
        details: {}
      });

      // Multiple entries from same IP
      logger.logAuthenticationAttempt({
        timestamp: now,
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });

      logger.logAuthenticationAttempt({
        timestamp: now,
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'failure'
      });
    });

    it('should provide comprehensive security statistics', () => {
      // Act
      const stats = logger.getSecurityStats();

      // Assert
      expect(stats.totalEntries).toBe(4);
      expect(stats.entriesByType).toHaveProperty('security_violation', 2);
      expect(stats.entriesByType).toHaveProperty('auth_success', 1);
      expect(stats.entriesByType).toHaveProperty('auth_failure', 1);
      expect(stats.entriesBySeverity).toHaveProperty('high', 2); // Both violations are high severity
      expect(stats.entriesBySeverity).toHaveProperty('low', 1); // auth_success
      expect(stats.entriesBySeverity).toHaveProperty('medium', 1); // auth_failure
      expect(stats.recentViolations).toBe(1); // Only one violation in last hour
    });

    it('should provide top IP addresses', () => {
      // Act
      const stats = logger.getSecurityStats();

      // Assert
      expect(stats.topIpAddresses).toHaveLength(2);
      expect(stats.topIpAddresses[0]).toEqual({ ip: '192.168.1.1', count: 3 });
      expect(stats.topIpAddresses[1]).toEqual({ ip: '192.168.1.2', count: 1 });
    });

    it('should provide top devices', () => {
      // Act
      const stats = logger.getSecurityStats();

      // Assert
      expect(stats.topDevices).toHaveLength(1);
      expect(stats.topDevices[0]).toEqual({ deviceId: 'device123', count: 2 });
    });
  });

  describe('Configuration Options', () => {
    it('should respect log level configuration', () => {
      // Arrange
      const highLevelLogger = new SecurityLogger({
        enableConsoleLogging: true,
        logLevel: 'high'
      });

      // Act - Log events with different severities
      highLevelLogger.logAuthenticationAttempt({
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success' // This will be 'low' severity
      });

      highLevelLogger.logSecurityViolation({
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        violationType: 'replay_attack', // This will be 'high' severity
        details: {}
      });

      // Assert - Only high severity events should be logged
      const logEntries = highLevelLogger.getLogEntries();
      expect(logEntries).toHaveLength(1);
      expect(logEntries[0]!.severity).toBe('high');
    });

    it('should support custom correlation ID generator', () => {
      // Arrange
      const customCorrelationId = 'custom-correlation-123';
      const customLogger = new SecurityLogger({
        correlationIdGenerator: () => customCorrelationId
      });

      // Act
      customLogger.logAuthenticationAttempt({
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });

      // Assert
      const logEntries = customLogger.getLogEntries();
      expect(logEntries[0]!.correlationId).toBe(customCorrelationId);
    });

    it('should support log rotation when enabled', () => {
      // Arrange
      const rotatingLogger = new SecurityLogger({
        enableLogRotation: true,
        maxLogEntries: 2
      });

      // Act - Add more entries than the limit
      for (let i = 0; i < 5; i++) {
        rotatingLogger.logAuthenticationAttempt({
          timestamp: new Date(),
          ipAddress: '192.168.1.1',
          userAgent: 'Test-Agent/1.0',
          outcome: 'success'
        });
      }

      // Assert - Should only keep the maximum number of entries
      const logEntries = rotatingLogger.getLogEntries();
      expect(logEntries).toHaveLength(2);
    });
  });

  describe('Log Export', () => {
    beforeEach(() => {
      logger.logAuthenticationAttempt({
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        userId: 'user123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });
    });

    it('should export logs in JSON format', () => {
      // Act
      const jsonExport = logger.exportLogs('json');

      // Assert
      expect(() => JSON.parse(jsonExport)).not.toThrow();
      const parsed = JSON.parse(jsonExport);
      expect(Array.isArray(parsed)).toBe(true);
      expect(parsed).toHaveLength(1);
      expect(parsed[0]).toHaveProperty('id');
      expect(parsed[0]).toHaveProperty('timestamp');
      expect(parsed[0]).toHaveProperty('eventType');
    });

    it('should export logs in CSV format', () => {
      // Act
      const csvExport = logger.exportLogs('csv');

      // Assert
      const lines = csvExport.split('\n');
      expect(lines).toHaveLength(2); // Header + 1 data row
      expect(lines[0]).toContain('id,timestamp,eventType');
      expect(lines[1]).toContain('device123');
    });
  });

  describe('Console Logging Output', () => {
    it('should output structured JSON when structured logging is enabled', () => {
      // Arrange
      const structuredLogger = new SecurityLogger({
        enableConsoleLogging: true,
        enableStructuredLogging: true
      });

      // Act
      structuredLogger.logAuthenticationAttempt({
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });

      // Assert
      expect(consoleSpy).toHaveBeenCalledWith(
        expect.stringContaining('"eventType":"auth_success"')
      );
      expect(consoleSpy).toHaveBeenCalledWith(
        expect.stringContaining('"deviceId":"device123"')
      );
    });

    it('should output human-readable format when structured logging is disabled', () => {
      // Arrange
      const humanReadableLogger = new SecurityLogger({
        enableConsoleLogging: true,
        enableStructuredLogging: false
      });

      // Act
      humanReadableLogger.logAuthenticationAttempt({
        timestamp: new Date('2024-01-01T12:00:00Z'),
        deviceId: 'device123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });

      // Assert
      expect(consoleSpy).toHaveBeenCalledWith(
        expect.stringMatching(/\[2024-01-01T12:00:00\.000Z\]\s+LOW\s+AUTH_SUCCESS\s+SUCCESS/)
      );
    });
  });

  describe('Utility Methods', () => {
    it('should clear all logs', () => {
      // Arrange
      logger.logAuthenticationAttempt({
        timestamp: new Date(),
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        outcome: 'success'
      });

      expect(logger.getLogEntries()).toHaveLength(1);

      // Act
      logger.clearLogs();

      // Assert
      expect(logger.getLogEntries()).toHaveLength(0);
    });
  });
});