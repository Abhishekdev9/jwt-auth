/**
 * Authentication Middleware Unit Tests
 * 
 * Comprehensive unit tests for the authentication middleware that verify:
 * - Proper verification order enforcement
 * - Secure failure handling with generic error responses
 * - Integration with all validator components
 * - Security logging and monitoring
 * - Rate limiting integration
 * - Error handling and edge cases
 */

import { Request, Response, NextFunction } from 'express';
import { AuthenticationMiddleware, AuthenticatedRequest, AuthMiddlewareConfig } from '../../middleware/AuthenticationMiddleware';
import { JWTPayload } from '../../utils/jwt';

// Mock implementations for testing
class MockJWTValidator {
  validateTokenSync = jest.fn();
  extractDeviceId = jest.fn();
}

class MockChallengeValidator {
  validateAndConsumeChallenge = jest.fn();
}

class MockSignatureVerifier {
  verifyRequestSignatures = jest.fn();
}

class MockNonceManager {
  validateNonceComprehensive = jest.fn();
}

class MockTimestampValidator {
  validateTimestampComprehensive = jest.fn();
}

class MockSecurityLogger {
  logSecurityEvent = jest.fn();
}

// Helper function to create mock request
function createMockRequest(overrides: Partial<Request> = {}): Request {
  return {
    get: jest.fn(),
    path: '/api/test',
    method: 'POST',
    body: { test: 'data' },
    ip: '192.168.1.1',
    connection: { remoteAddress: '192.168.1.1' },
    ...overrides
  } as any;
}

// Helper function to create mock response
function createMockResponse(): Response {
  const res = {
    status: jest.fn().mockReturnThis(),
    json: jest.fn().mockReturnThis(),
    set: jest.fn().mockReturnThis()
  };
  return res as any;
}

// Helper function to create mock next function
function createMockNext(): NextFunction {
  return jest.fn();
}

// Helper function to create valid auth headers
function createValidAuthHeaders() {
  return {
    'Authorization': 'Bearer valid.jwt.token',
    'X-Device-Signature': 'valid-device-signature',
    'X-Payload-Signature': 'valid-payload-signature',
    'X-Challenge': 'valid-challenge-token',
    'X-Timestamp': '1234567890000',
    'X-Nonce': 'valid-nonce'
  };
}

describe('AuthenticationMiddleware', () => {
  let mockJWTValidator: MockJWTValidator;
  let mockChallengeValidator: MockChallengeValidator;
  let mockSignatureVerifier: MockSignatureVerifier;
  let mockNonceManager: MockNonceManager;
  let mockTimestampValidator: MockTimestampValidator;
  let mockSecurityLogger: MockSecurityLogger;
  let middleware: AuthenticationMiddleware;
  let config: AuthMiddlewareConfig;

  beforeEach(() => {
    // Create fresh mock instances for each test
    mockJWTValidator = new MockJWTValidator();
    mockChallengeValidator = new MockChallengeValidator();
    mockSignatureVerifier = new MockSignatureVerifier();
    mockNonceManager = new MockNonceManager();
    mockTimestampValidator = new MockTimestampValidator();
    mockSecurityLogger = new MockSecurityLogger();

    // Create middleware configuration
    config = {
      jwtValidator: mockJWTValidator as any,
      challengeValidator: mockChallengeValidator as any,
      signatureVerifier: mockSignatureVerifier as any,
      nonceManager: mockNonceManager as any,
      timestampValidator: mockTimestampValidator as any,
      securityLogger: mockSecurityLogger.logSecurityEvent,
      skipRateLimit: true, // Skip rate limiting for most tests
      responseDelayMs: 0 // No delay for faster tests
    };

    middleware = new AuthenticationMiddleware(config);
  });

  describe('Successful Authentication Flow', () => {
    it('should authenticate valid request and call next()', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      // Mock request headers
      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      // Mock successful validations
      const mockJWTPayload: JWTPayload = {
        sub: 'user123',
        deviceId: 'device123',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'jwt-auth-system'
      };

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: mockJWTPayload
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockResolvedValue({});
      mockSignatureVerifier.verifyRequestSignatures.mockResolvedValue({
        isValid: true,
        deviceId: 'device123'
      });
      mockNonceManager.validateNonceComprehensive.mockResolvedValue({
        isValid: true,
        isReplayAttack: false
      });
      mockTimestampValidator.validateTimestampComprehensive.mockReturnValue({
        isValid: true,
        isViolation: false,
        serverTime: Date.now(),
        timeDifference: 100
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(next).toHaveBeenCalledWith();
      expect((req as AuthenticatedRequest).auth).toBeDefined();
      expect((req as AuthenticatedRequest).auth?.deviceId).toBe('device123');
      expect((req as AuthenticatedRequest).auth?.userId).toBe('user123');
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_success',
          deviceId: 'device123',
          userId: 'user123'
        })
      );
    });

    it('should validate components in correct order', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      // Mock successful validations with call tracking
      const callOrder: string[] = [];

      mockJWTValidator.validateTokenSync.mockImplementation(() => {
        callOrder.push('jwt');
        return { isValid: true, payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' } };
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');

      mockChallengeValidator.validateAndConsumeChallenge.mockImplementation(async () => {
        callOrder.push('challenge');
        return {};
      });

      mockSignatureVerifier.verifyRequestSignatures.mockImplementation(async () => {
        callOrder.push('signature');
        return { isValid: true, deviceId: 'device123' };
      });

      mockNonceManager.validateNonceComprehensive.mockImplementation(async () => {
        callOrder.push('nonce');
        return { isValid: true, isReplayAttack: false };
      });

      mockTimestampValidator.validateTimestampComprehensive.mockImplementation(() => {
        callOrder.push('timestamp');
        return { isValid: true, isViolation: false, serverTime: Date.now(), timeDifference: 100 };
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert - Verify correct order: JWT → Challenge → Signatures → Nonce → Timestamp
      expect(callOrder).toEqual(['jwt', 'challenge', 'signature', 'nonce', 'timestamp']);
      expect(next).toHaveBeenCalled();
    });
  });

  describe('Authentication Failures', () => {
    it('should handle missing Authorization header', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      (req.get as jest.Mock).mockImplementation((header: string) => {
        if (header === 'Authorization') return undefined;
        return 'mock-value';
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith({
        error: 'Authentication failed',
        timestamp: expect.any(String)
      });
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          error: 'Missing or invalid Authorization header'
        })
      );
    });

    it('should handle JWT validation failure', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: false,
        error: 'Token expired'
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith({
        error: 'Authentication failed',
        timestamp: expect.any(String)
      });
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          errorType: 'jwt'
        })
      );
    });

    it('should handle challenge validation failure', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' }
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockRejectedValue(new Error('Challenge expired'));

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          errorType: 'challenge'
        })
      );
    });

    it('should handle signature verification failure', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' }
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockResolvedValue({});
      mockSignatureVerifier.verifyRequestSignatures.mockResolvedValue({
        isValid: false,
        deviceId: 'device123',
        error: 'Device signature verification failed'
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          errorType: 'signature'
        })
      );
    });

    it('should handle replay attack detection', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' }
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockResolvedValue({});
      mockSignatureVerifier.verifyRequestSignatures.mockResolvedValue({
        isValid: true,
        deviceId: 'device123'
      });
      mockNonceManager.validateNonceComprehensive.mockResolvedValue({
        isValid: false,
        isReplayAttack: true,
        reason: 'Nonce has been used before'
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'security_violation',
          errorType: 'nonce'
        })
      );
    });

    it('should handle timestamp violation', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' }
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockResolvedValue({});
      mockSignatureVerifier.verifyRequestSignatures.mockResolvedValue({
        isValid: true,
        deviceId: 'device123'
      });
      mockNonceManager.validateNonceComprehensive.mockResolvedValue({
        isValid: true,
        isReplayAttack: false
      });
      mockTimestampValidator.validateTimestampComprehensive.mockReturnValue({
        isValid: false,
        isViolation: true,
        reason: 'Timestamp outside acceptable window',
        serverTime: Date.now(),
        timeDifference: 60000
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          errorType: 'timestamp'
        })
      );
    });
  });

  describe('Rate Limiting', () => {
    it('should handle rate limit exceeded', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      const rateLimiter = jest.fn().mockResolvedValue({
        allowed: false,
        retryAfter: 60
      });

      const middlewareWithRateLimit = new AuthenticationMiddleware({
        ...config,
        rateLimiter,
        skipRateLimit: false
      });

      // Act
      await middlewareWithRateLimit.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(429);
      expect(res.set).toHaveBeenCalledWith('Retry-After', '60');
      expect(res.json).toHaveBeenCalledWith({
        error: 'Too many requests',
        timestamp: expect.any(String)
      });
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'rate_limit_exceeded'
        })
      );
    });

    it('should skip rate limiting when configured', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      const rateLimiter = jest.fn().mockResolvedValue({
        allowed: false,
        retryAfter: 60
      });

      const middlewareWithSkippedRateLimit = new AuthenticationMiddleware({
        ...config,
        rateLimiter,
        skipRateLimit: true
      });

      (req.get as jest.Mock).mockImplementation(() => undefined); // Missing headers will cause auth failure

      // Act
      await middlewareWithSkippedRateLimit.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(rateLimiter).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(401); // Should fail on missing headers, not rate limit
    });
  });

  describe('Error Handling', () => {
    it('should handle internal errors securely', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      // Mock an internal error only for the first call (Authorization header)
      let callCount = 0;
      (req.get as jest.Mock).mockImplementation((_header: string) => {
        callCount++;
        if (callCount === 1) {
          throw new Error('Internal error');
        }
        return 'Test-Agent/1.0'; // Return valid user agent for subsequent calls
      });

      // Suppress console.error for this test
      const consoleSpy = jest.spyOn(console, 'error').mockImplementation();

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(500);
      expect(res.json).toHaveBeenCalledWith({
        error: 'Authentication service unavailable',
        timestamp: expect.any(String)
      });
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          errorType: 'internal'
        })
      );

      // Clean up
      consoleSpy.mockRestore();
    });

    it('should return generic error messages for security', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: false,
        error: 'Detailed internal error message that should not be exposed'
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.json).toHaveBeenCalledWith({
        error: 'Authentication failed', // Generic message, not the detailed error
        timestamp: expect.any(String)
      });
    });

    it('should use custom generic error message when configured', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      const customMiddleware = new AuthenticationMiddleware({
        ...config,
        genericErrorMessage: 'Access denied'
      });

      (req.get as jest.Mock).mockImplementation(() => undefined); // Missing headers

      // Act
      await customMiddleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.json).toHaveBeenCalledWith({
        error: 'Access denied',
        timestamp: expect.any(String)
      });
    });
  });

  describe('Header Validation', () => {
    it('should validate all required headers are present', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      const incompleteHeaders = {
        'Authorization': 'Bearer valid.jwt.token',
        'X-Device-Signature': 'valid-device-signature',
        // Missing other required headers
      };

      (req.get as jest.Mock).mockImplementation((header: string) => incompleteHeaders[header as keyof typeof incompleteHeaders]);

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
    });

    it('should validate timestamp header format', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();

      const invalidTimestampHeaders = {
        ...createValidAuthHeaders(),
        'X-Timestamp': 'invalid-timestamp'
      };

      (req.get as jest.Mock).mockImplementation((header: string) => invalidTimestampHeaders[header as keyof typeof invalidTimestampHeaders]);

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          error: 'Invalid X-Timestamp header format'
        })
      );
    });
  });

  describe('Security Logging', () => {
    it('should log all authentication attempts with comprehensive context', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => {
        if (header === 'User-Agent') return 'Test-Agent/1.0';
        return authHeaders[header as keyof typeof authHeaders];
      });

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' }
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockResolvedValue({});
      mockSignatureVerifier.verifyRequestSignatures.mockResolvedValue({
        isValid: true,
        deviceId: 'device123'
      });
      mockNonceManager.validateNonceComprehensive.mockResolvedValue({
        isValid: true,
        isReplayAttack: false
      });
      mockTimestampValidator.validateTimestampComprehensive.mockReturnValue({
        isValid: true,
        isViolation: false,
        serverTime: Date.now(),
        timeDifference: 100
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith({
        type: 'auth_success',
        timestamp: expect.any(Date),
        deviceId: 'device123',
        userId: 'user123',
        ipAddress: '192.168.1.1',
        userAgent: 'Test-Agent/1.0',
        endpoint: '/api/test',
        method: 'POST'
      });
    });

    it('should log security violations with detailed context', async () => {
      // Arrange
      const req = createMockRequest();
      const res = createMockResponse();
      const next = createMockNext();
      const authHeaders = createValidAuthHeaders();

      (req.get as jest.Mock).mockImplementation((header: string) => authHeaders[header as keyof typeof authHeaders]);

      mockJWTValidator.validateTokenSync.mockReturnValue({
        isValid: true,
        payload: { sub: 'user123', deviceId: 'device123', iat: 1, exp: 2, iss: 'test' }
      });
      mockJWTValidator.extractDeviceId.mockReturnValue('device123');
      mockChallengeValidator.validateAndConsumeChallenge.mockResolvedValue({});
      mockSignatureVerifier.verifyRequestSignatures.mockResolvedValue({
        isValid: false,
        deviceId: 'device123',
        error: 'Device signature verification failed'
      });

      // Act
      await middleware.authenticate(req as AuthenticatedRequest, res, next);

      // Assert
      expect(mockSecurityLogger.logSecurityEvent).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'auth_failure',
          error: 'Device signature verification failed',
          errorType: 'signature'
        })
      );
    });
  });

  describe('Utility Functions', () => {
    it('should provide factory function for easy middleware creation', () => {
      // Act
      const middlewareFunction = AuthenticationMiddleware.create(config);

      // Assert
      expect(typeof middlewareFunction).toBe('function');
    });

    it('should provide statistics for monitoring', () => {
      // Act
      const stats = middleware.getStats();

      // Assert
      expect(stats).toHaveProperty('config');
      expect(stats).toHaveProperty('timestamp');
      expect(stats.config).toHaveProperty('skipRateLimit');
      expect(stats.config).toHaveProperty('genericErrorMessage');
      expect(stats.config).toHaveProperty('responseDelayMs');
    });
  });
});

describe('Utility Functions', () => {
  describe('isAuthenticatedRequest', () => {
    it('should return true for authenticated request', () => {
      // Arrange
      const req = {
        auth: {
          deviceId: 'device123',
          userId: 'user123',
          jwtPayload: {} as JWTPayload,
          validatedAt: new Date(),
          ipAddress: '192.168.1.1',
          userAgent: 'test'
        }
      } as AuthenticatedRequest;

      // Act & Assert
      expect(require('../../middleware/AuthenticationMiddleware').isAuthenticatedRequest(req)).toBe(true);
    });

    it('should return false for non-authenticated request', () => {
      // Arrange
      const req = {} as Request;

      // Act & Assert
      expect(require('../../middleware/AuthenticationMiddleware').isAuthenticatedRequest(req)).toBe(false);
    });
  });

  describe('getDeviceId', () => {
    it('should return device ID from authenticated request', () => {
      // Arrange
      const req = {
        auth: {
          deviceId: 'device123',
          userId: 'user123',
          jwtPayload: {} as JWTPayload,
          validatedAt: new Date(),
          ipAddress: '192.168.1.1',
          userAgent: 'test'
        }
      } as AuthenticatedRequest;

      // Act & Assert
      expect(require('../../middleware/AuthenticationMiddleware').getDeviceId(req)).toBe('device123');
    });

    it('should return undefined for non-authenticated request', () => {
      // Arrange
      const req = {} as Request;

      // Act & Assert
      expect(require('../../middleware/AuthenticationMiddleware').getDeviceId(req)).toBeUndefined();
    });
  });

  describe('getUserId', () => {
    it('should return user ID from authenticated request', () => {
      // Arrange
      const req = {
        auth: {
          deviceId: 'device123',
          userId: 'user123',
          jwtPayload: {} as JWTPayload,
          validatedAt: new Date(),
          ipAddress: '192.168.1.1',
          userAgent: 'test'
        }
      } as AuthenticatedRequest;

      // Act & Assert
      expect(require('../../middleware/AuthenticationMiddleware').getUserId(req)).toBe('user123');
    });

    it('should return undefined for non-authenticated request', () => {
      // Arrange
      const req = {} as Request;

      // Act & Assert
      expect(require('../../middleware/AuthenticationMiddleware').getUserId(req)).toBeUndefined();
    });
  });
});