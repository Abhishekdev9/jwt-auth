/**
 * SecurityLogger - Comprehensive logging of all security events
 * 
 * This class provides structured security event logging with severity classification,
 * machine-readable format, and comprehensive context capture. It implements the
 * security logging requirements for monitoring and incident investigation.
 * 
 * Requirements: 6.1, 6.2, 6.3, 6.4, 6.5
 */

export interface SecurityLogEntry {
  id: string;
  timestamp: Date;
  eventType: 'auth_attempt' | 'security_violation' | 'rate_limit' | 'device_registration' | 'auth_success' | 'auth_failure';
  deviceId?: string;
  userId?: string;
  ipAddress: string;
  userAgent: string;
  endpoint?: string;
  method?: string;
  outcome: 'success' | 'failure' | 'blocked';
  details: Record<string, any>;
  severity: 'low' | 'medium' | 'high' | 'critical';
  correlationId?: string;
}

export interface AuthEvent {
  timestamp: Date;
  deviceId?: string;
  userId?: string;
  ipAddress: string;
  userAgent: string;
  endpoint?: string;
  method?: string;
  outcome: 'success' | 'failure';
  failureReason?: string;
  details?: Record<string, any>;
}

export interface SecurityViolation {
  timestamp: Date;
  deviceId?: string;
  userId?: string;
  ipAddress: string;
  userAgent: string;
  endpoint?: string;
  method?: string;
  violationType: 'signature_failure' | 'replay_attack' | 'timestamp_violation' | 'rate_limit_exceeded' | 'invalid_challenge';
  details: Record<string, any>;
  severity?: 'low' | 'medium' | 'high' | 'critical';
}

export interface RateLimitEvent {
  timestamp: Date;
  ipAddress: string;
  userAgent: string;
  endpoint: string;
  method: string;
  requestCount: number;
  windowSize: number;
  retryAfter?: number;
  details?: Record<string, any>;
}

export interface DeviceEvent {
  timestamp: Date;
  deviceId: string;
  userId?: string;
  ipAddress: string;
  userAgent: string;
  eventType: 'registration' | 'key_rotation' | 'deactivation';
  outcome: 'success' | 'failure';
  details?: Record<string, any>;
}

export interface SecurityLoggerConfig {
  enableConsoleLogging?: boolean;
  enableFileLogging?: boolean;
  logFilePath?: string;
  enableStructuredLogging?: boolean;
  correlationIdGenerator?: () => string;
  logLevel?: 'low' | 'medium' | 'high' | 'critical';
  maxLogEntries?: number;
  enableLogRotation?: boolean;
}

/**
 * SecurityLogger class for comprehensive security event logging
 * 
 * This class provides structured logging of all security-related events with
 * proper severity classification, machine-readable format, and comprehensive
 * context capture for security monitoring and incident investigation.
 */
export class SecurityLogger {
  private readonly config: Required<SecurityLoggerConfig>;
  private readonly logEntries: SecurityLogEntry[] = [];
  private logCounter = 0;

  constructor(config: SecurityLoggerConfig = {}) {
    this.config = {
      enableConsoleLogging: config.enableConsoleLogging ?? true,
      enableFileLogging: config.enableFileLogging ?? false,
      logFilePath: config.logFilePath ?? './security.log',
      enableStructuredLogging: config.enableStructuredLogging ?? true,
      correlationIdGenerator: config.correlationIdGenerator ?? this.generateCorrelationId,
      logLevel: config.logLevel ?? 'low',
      maxLogEntries: config.maxLogEntries ?? 10000,
      enableLogRotation: config.enableLogRotation ?? false
    };
  }

  /**
   * Log authentication attempt events
   * Requirements: 6.1
   */
  logAuthenticationAttempt(event: AuthEvent): void {
    const severity = this.determineSeverity(event.outcome, event.failureReason);
    
    const logEntry: SecurityLogEntry = {
      id: this.generateLogId(),
      timestamp: event.timestamp,
      eventType: event.outcome === 'success' ? 'auth_success' : 'auth_failure',
      ...(event.deviceId && { deviceId: event.deviceId }),
      ...(event.userId && { userId: event.userId }),
      ipAddress: event.ipAddress,
      userAgent: event.userAgent,
      ...(event.endpoint && { endpoint: event.endpoint }),
      ...(event.method && { method: event.method }),
      outcome: event.outcome,
      details: {
        failureReason: event.failureReason,
        ...event.details
      },
      severity,
      correlationId: this.config.correlationIdGenerator()
    };

    this.writeLogEntry(logEntry);
  }

  /**
   * Log security violation events
   * Requirements: 6.2, 6.3
   */
  logSecurityViolation(violation: SecurityViolation): void {
    const severity = violation.severity || this.determineViolationSeverity(violation.violationType);
    
    const logEntry: SecurityLogEntry = {
      id: this.generateLogId(),
      timestamp: violation.timestamp,
      eventType: 'security_violation',
      ...(violation.deviceId && { deviceId: violation.deviceId }),
      ...(violation.userId && { userId: violation.userId }),
      ipAddress: violation.ipAddress,
      userAgent: violation.userAgent,
      ...(violation.endpoint && { endpoint: violation.endpoint }),
      ...(violation.method && { method: violation.method }),
      outcome: 'blocked',
      details: {
        violationType: violation.violationType,
        ...violation.details
      },
      severity,
      correlationId: this.config.correlationIdGenerator()
    };

    this.writeLogEntry(logEntry);
  }

  /**
   * Log rate limiting events
   * Requirements: 6.4
   */
  logRateLimitExceeded(event: RateLimitEvent): void {
    const logEntry: SecurityLogEntry = {
      id: this.generateLogId(),
      timestamp: event.timestamp,
      eventType: 'rate_limit',
      ipAddress: event.ipAddress,
      userAgent: event.userAgent,
      endpoint: event.endpoint,
      method: event.method,
      outcome: 'blocked',
      details: {
        requestCount: event.requestCount,
        windowSize: event.windowSize,
        retryAfter: event.retryAfter,
        ...event.details
      },
      severity: 'medium',
      correlationId: this.config.correlationIdGenerator()
    };

    this.writeLogEntry(logEntry);
  }

  /**
   * Log device registration events
   * Requirements: 6.1
   */
  logDeviceRegistration(event: DeviceEvent): void {
    const severity = event.outcome === 'success' ? 'low' : 'medium';
    
    const logEntry: SecurityLogEntry = {
      id: this.generateLogId(),
      timestamp: event.timestamp,
      eventType: 'device_registration',
      deviceId: event.deviceId,
      ...(event.userId && { userId: event.userId }),
      ipAddress: event.ipAddress,
      userAgent: event.userAgent,
      outcome: event.outcome,
      details: {
        eventType: event.eventType,
        ...event.details
      },
      severity,
      correlationId: this.config.correlationIdGenerator()
    };

    this.writeLogEntry(logEntry);
  }

  /**
   * Log generic security event (for middleware integration)
   */
  logSecurityEvent(event: {
    type: 'auth_success' | 'auth_failure' | 'security_violation' | 'rate_limit_exceeded';
    timestamp: Date;
    deviceId?: string;
    userId?: string;
    ipAddress: string;
    userAgent: string;
    endpoint?: string;
    method?: string;
    error?: string;
    errorType?: string;
    details?: any;
  }): void {
    let eventType: SecurityLogEntry['eventType'];
    let outcome: SecurityLogEntry['outcome'];
    let severity: SecurityLogEntry['severity'];

    switch (event.type) {
      case 'auth_success':
        eventType = 'auth_success';
        outcome = 'success';
        severity = 'low';
        break;
      case 'auth_failure':
        eventType = 'auth_failure';
        outcome = 'failure';
        severity = this.determineSeverity('failure', event.error);
        break;
      case 'security_violation':
        eventType = 'security_violation';
        outcome = 'blocked';
        severity = this.determineViolationSeverity(event.errorType as any);
        break;
      case 'rate_limit_exceeded':
        eventType = 'rate_limit';
        outcome = 'blocked';
        severity = 'medium';
        break;
      default:
        eventType = 'auth_failure';
        outcome = 'failure';
        severity = 'medium';
    }

    const logEntry: SecurityLogEntry = {
      id: this.generateLogId(),
      timestamp: event.timestamp,
      eventType,
      ...(event.deviceId && { deviceId: event.deviceId }),
      ...(event.userId && { userId: event.userId }),
      ipAddress: event.ipAddress,
      userAgent: event.userAgent,
      ...(event.endpoint && { endpoint: event.endpoint }),
      ...(event.method && { method: event.method }),
      outcome,
      details: {
        error: event.error,
        errorType: event.errorType,
        ...event.details
      },
      severity,
      correlationId: this.config.correlationIdGenerator()
    };

    this.writeLogEntry(logEntry);
  }

  /**
   * Write log entry to configured outputs
   * Requirements: 6.5 (machine-readable format)
   */
  private writeLogEntry(entry: SecurityLogEntry): void {
    // Check if entry meets minimum log level
    if (!this.shouldLog(entry.severity)) {
      return;
    }

    // Add to in-memory storage
    this.addToMemoryStorage(entry);

    // Console logging
    if (this.config.enableConsoleLogging) {
      this.writeToConsole(entry);
    }

    // File logging (placeholder - would need actual file system integration)
    if (this.config.enableFileLogging) {
      this.writeToFile(entry);
    }
  }

  /**
   * Write log entry to console with structured format
   */
  private writeToConsole(entry: SecurityLogEntry): void {
    if (this.config.enableStructuredLogging) {
      // Structured JSON logging for machine processing
      console.log(JSON.stringify({
        ...entry,
        timestamp: entry.timestamp.toISOString()
      }));
    } else {
      // Human-readable format
      const level = entry.severity.toUpperCase().padEnd(8);
      const type = entry.eventType.toUpperCase().padEnd(18);
      const outcome = entry.outcome.toUpperCase().padEnd(8);
      
      console.log(
        `[${entry.timestamp.toISOString()}] ${level} ${type} ${outcome} ` +
        `IP:${entry.ipAddress} ` +
        `${entry.deviceId ? `Device:${entry.deviceId} ` : ''}` +
        `${entry.endpoint ? `${entry.method}:${entry.endpoint} ` : ''}` +
        `${entry.details.error ? `Error:${entry.details.error}` : ''}`
      );
    }
  }

  /**
   * Write log entry to file (placeholder implementation)
   */
  private writeToFile(entry: SecurityLogEntry): void {
    // In a real implementation, this would write to the configured log file
    // For now, we'll just simulate file logging
    const logLine = JSON.stringify({
      ...entry,
      timestamp: entry.timestamp.toISOString()
    }) + '\n';
    
    // This would be replaced with actual file system operations
    console.log(`[FILE LOG] ${logLine.trim()}`);
  }

  /**
   * Add log entry to in-memory storage with rotation
   */
  private addToMemoryStorage(entry: SecurityLogEntry): void {
    this.logEntries.push(entry);
    
    // Implement log rotation if enabled
    if (this.config.enableLogRotation && this.logEntries.length > this.config.maxLogEntries) {
      // Remove oldest entries to maintain max size
      const removeCount = this.logEntries.length - this.config.maxLogEntries;
      this.logEntries.splice(0, removeCount);
    }
  }

  /**
   * Determine if log entry should be written based on configured log level
   */
  private shouldLog(severity: SecurityLogEntry['severity']): boolean {
    const severityLevels = { low: 1, medium: 2, high: 3, critical: 4 };
    const entrySeverity = severityLevels[severity];
    const configuredLevel = severityLevels[this.config.logLevel];
    
    return entrySeverity >= configuredLevel;
  }

  /**
   * Determine severity based on authentication outcome and failure reason
   */
  private determineSeverity(outcome: string, failureReason?: string): SecurityLogEntry['severity'] {
    if (outcome === 'success') {
      return 'low';
    }

    if (!failureReason) {
      return 'medium';
    }

    // High severity for security-related failures
    if (failureReason.includes('signature') || 
        failureReason.includes('replay') || 
        failureReason.includes('violation')) {
      return 'high';
    }

    // Medium severity for authentication failures
    if (failureReason.includes('jwt') || 
        failureReason.includes('challenge') || 
        failureReason.includes('timestamp')) {
      return 'medium';
    }

    return 'medium';
  }

  /**
   * Determine severity based on violation type
   */
  private determineViolationSeverity(violationType: string): SecurityLogEntry['severity'] {
    switch (violationType) {
      case 'signature_failure':
      case 'replay_attack':
        return 'high';
      case 'timestamp_violation':
      case 'invalid_challenge':
        return 'medium';
      case 'rate_limit_exceeded':
        return 'medium';
      default:
        return 'medium';
    }
  }

  /**
   * Generate unique log entry ID
   */
  private generateLogId(): string {
    this.logCounter++;
    const timestamp = Date.now();
    return `log_${timestamp}_${this.logCounter.toString().padStart(6, '0')}`;
  }

  /**
   * Generate correlation ID for request tracking
   */
  private generateCorrelationId(): string {
    const timestamp = Date.now();
    const random = Math.random().toString(36).substring(2, 8);
    return `corr_${timestamp}_${random}`;
  }

  /**
   * Get log entries for analysis (with optional filtering)
   */
  getLogEntries(filter?: {
    eventType?: SecurityLogEntry['eventType'];
    severity?: SecurityLogEntry['severity'];
    deviceId?: string;
    ipAddress?: string;
    since?: Date;
    limit?: number;
  }): SecurityLogEntry[] {
    let entries = [...this.logEntries];

    if (filter) {
      if (filter.eventType) {
        entries = entries.filter(e => e.eventType === filter.eventType);
      }
      if (filter.severity) {
        entries = entries.filter(e => e.severity === filter.severity);
      }
      if (filter.deviceId) {
        entries = entries.filter(e => e.deviceId === filter.deviceId);
      }
      if (filter.ipAddress) {
        entries = entries.filter(e => e.ipAddress === filter.ipAddress);
      }
      if (filter.since) {
        entries = entries.filter(e => e.timestamp >= filter.since!);
      }
      if (filter.limit) {
        entries = entries.slice(-filter.limit);
      }
    }

    return entries;
  }

  /**
   * Get security statistics for monitoring
   */
  getSecurityStats(): {
    totalEntries: number;
    entriesByType: Record<string, number>;
    entriesBySeverity: Record<string, number>;
    recentViolations: number;
    topIpAddresses: Array<{ ip: string; count: number }>;
    topDevices: Array<{ deviceId: string; count: number }>;
  } {
    const now = new Date();
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);

    const entriesByType: Record<string, number> = {};
    const entriesBySeverity: Record<string, number> = {};
    const ipCounts: Record<string, number> = {};
    const deviceCounts: Record<string, number> = {};
    let recentViolations = 0;

    for (const entry of this.logEntries) {
      // Count by type
      entriesByType[entry.eventType] = (entriesByType[entry.eventType] || 0) + 1;
      
      // Count by severity
      entriesBySeverity[entry.severity] = (entriesBySeverity[entry.severity] || 0) + 1;
      
      // Count by IP
      ipCounts[entry.ipAddress] = (ipCounts[entry.ipAddress] || 0) + 1;
      
      // Count by device
      if (entry.deviceId) {
        deviceCounts[entry.deviceId] = (deviceCounts[entry.deviceId] || 0) + 1;
      }
      
      // Count recent violations
      if (entry.eventType === 'security_violation' && entry.timestamp >= oneHourAgo) {
        recentViolations++;
      }
    }

    // Sort and limit top IPs and devices
    const topIpAddresses = Object.entries(ipCounts)
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    const topDevices = Object.entries(deviceCounts)
      .map(([deviceId, count]) => ({ deviceId, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    return {
      totalEntries: this.logEntries.length,
      entriesByType,
      entriesBySeverity,
      recentViolations,
      topIpAddresses,
      topDevices
    };
  }

  /**
   * Clear all log entries (for testing purposes)
   */
  clearLogs(): void {
    this.logEntries.length = 0;
    this.logCounter = 0;
  }

  /**
   * Export logs in various formats
   */
  exportLogs(format: 'json' | 'csv' = 'json'): string {
    if (format === 'json') {
      return JSON.stringify(this.logEntries.map(entry => ({
        ...entry,
        timestamp: entry.timestamp.toISOString()
      })), null, 2);
    }

    if (format === 'csv') {
      const headers = ['id', 'timestamp', 'eventType', 'deviceId', 'userId', 'ipAddress', 'outcome', 'severity'];
      const csvLines = [headers.join(',')];
      
      for (const entry of this.logEntries) {
        const row = [
          entry.id,
          entry.timestamp.toISOString(),
          entry.eventType,
          entry.deviceId || '',
          entry.userId || '',
          entry.ipAddress,
          entry.outcome,
          entry.severity
        ];
        csvLines.push(row.join(','));
      }
      
      return csvLines.join('\n');
    }

    return '';
  }
}

/**
 * Default security logger instance
 */
export const securityLogger = new SecurityLogger();

/**
 * Factory function to create a security logger with custom configuration
 */
export function createSecurityLogger(config: SecurityLoggerConfig = {}): SecurityLogger {
  return new SecurityLogger(config);
}