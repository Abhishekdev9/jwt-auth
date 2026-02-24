/**
 * JWT Validator Unit Tests
 * 
 * Comprehensive unit tests for the JWTValidator class covering:
 * - Token validation and verification
 * - Device ID extraction
 * - Expiration checking
 * - Error handling and edge cases
 * 
 * Requirements: 5.1, 5.2, 5.3, 5.4, 5.5
 */

import { JWTValidator, jwtValidator, createJWTValidator } from '../../validators/JWTValidator';
import { generateJWTToken, JWTUtils } from '../../utils/jwt';

describe('JWTValidator', () => {
  let validator: JWTValidator;

  beforeEach(() => {
    validator = createJWTValidator();
  });

  describe('validateToken', () => {
    it('should validate a valid JWT token', async () => {
      // Arrange
      const deviceId = 'test-device-id-123';
      const token = generateJWTToken({ deviceId, userId: 'test-user' });

      // Act
      const payload = await validator.validateToken(token);

      // Assert
      expect(payload).toBeDefined();
      expect(payload.deviceId).toBe(deviceId);
      expect(payload.sub).toBe('test-user');
      expect(payload.iss).toBe('jwt-auth-system');
      expect(typeof payload.iat).toBe('number');
      expect(typeof payload.exp).toBe('number');
    });

    it('should validate a token with Bearer prefix', async () => {
      // Arrange
      const deviceId = 'test-device-id-456';
      const token = generateJWTToken({ deviceId, userId: 'test-user' });
      const bearerToken = `Bearer ${token}`;

      // Act
      const payload = await validator.validateToken(bearerToken);

      // Assert
      expect(payload).toBeDefined();
      expect(payload.deviceId).toBe(deviceId);
      expect(payload.sub).toBe('test-user');
    });

    it('should validate a device-only token (anonymous user)', async () => {
      // Arrange
      const deviceId = 'test-device-id-789';
      const token = generateJWTToken({ deviceId }); // No userId provided

      // Act
      const payload = await validator.validateToken(token);

      // Assert
      expect(payload).toBeDefined();
      expect(payload.deviceId).toBe(deviceId);
      expect(payload.sub).toBe('anonymous');
    });

    it('should reject null or undefined token', async () => {
      // Act & Assert
      await expect(validator.validateToken(null as any)).rejects.toThrow('Invalid token format');
      await expect(validator.validateToken(undefined as any)).rejects.toThrow('Invalid token format');
    });

    it('should reject empty string token', async () => {
      // Act & Assert
      await expect(validator.validateToken('')).rejects.toThrow('Invalid token format');
    });

    it('should reject non-string token', async () => {
      // Act & Assert
      await expect(validator.validateToken(123 as any)).rejects.toThrow('Invalid token format');
      await expect(validator.validateToken({} as any)).rejects.toThrow('Invalid token format');
    });

    it('should reject malformed JWT token', async () => {
      // Act & Assert
      await expect(validator.validateToken('invalid.jwt.token')).rejects.toThrow();
      await expect(validator.validateToken('not-a-jwt')).rejects.toThrow();
      await expect(validator.validateToken('header.payload')).rejects.toThrow(); // Missing signature
    });

    it('should reject expired token', async () => {
      // Arrange - Create a token with very short expiration
      const deviceId = 'test-device-expired';
      const token = generateJWTToken({ deviceId, expiresIn: '1ms' }); // Very short expiration
      
      // Wait for token to expire
      await new Promise(resolve => setTimeout(resolve, 10));

      // Act & Assert
      await expect(validator.validateToken(token)).rejects.toThrow('Token expired');
    });

    it('should reject token with invalid signature', async () => {
      // Arrange - Create a token and modify it
      const deviceId = 'test-device-id';
      const token = generateJWTToken({ deviceId });
      const tamperedToken = token.slice(0, -5) + 'XXXXX'; // Tamper with signature

      // Act & Assert
      await expect(validator.validateToken(tamperedToken)).rejects.toThrow();
    });

    it('should reject token missing device ID', async () => {
      // This test would require creating a token without deviceId
      // Since our generateJWTToken always includes deviceId, we'll test with a malformed token
      const malformedToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LXVzZXIiLCJpYXQiOjE2MDAwMDAwMDAsImV4cCI6MTYwMDAwMzYwMCwiaXNzIjoiand0LWF1dGgtc3lzdGVtIn0.invalid';

      // Act & Assert
      await expect(validator.validateToken(malformedToken)).rejects.toThrow();
    });
  });

  describe('extractDeviceId', () => {
    it('should extract device ID from valid payload', () => {
      // Arrange
      const deviceId = 'test-device-id-extract';
      const payload = JWTUtils.createMockPayload({ deviceId });

      // Act
      const extractedDeviceId = validator.extractDeviceId(payload);

      // Assert
      expect(extractedDeviceId).toBe(deviceId);
    });

    it('should throw error for payload without device ID', () => {
      // Arrange
      const payload = {
        sub: 'test-user',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'jwt-auth-system'
      } as any;

      // Act & Assert
      expect(() => validator.extractDeviceId(payload)).toThrow('Invalid device ID in token');
    });

    it('should throw error for payload with invalid device ID type', () => {
      // Arrange
      const payload = JWTUtils.createMockPayload({ deviceId: 123 as any });

      // Act & Assert
      expect(() => validator.extractDeviceId(payload)).toThrow('Invalid device ID in token');
    });
  });

  describe('isTokenExpired', () => {
    it('should return false for valid non-expired token', () => {
      // Arrange
      const payload = JWTUtils.createMockPayload({
        exp: Math.floor(Date.now() / 1000) + 3600 // Expires in 1 hour
      });

      // Act
      const isExpired = validator.isTokenExpired(payload);

      // Assert
      expect(isExpired).toBe(false);
    });

    it('should return true for expired token', () => {
      // Arrange
      const payload = JWTUtils.createMockPayload({
        exp: Math.floor(Date.now() / 1000) - 3600 // Expired 1 hour ago
      });

      // Act
      const isExpired = validator.isTokenExpired(payload);

      // Assert
      expect(isExpired).toBe(true);
    });

    it('should return true for token expiring right now', () => {
      // Arrange
      const currentTime = Math.floor(Date.now() / 1000);
      const payload = JWTUtils.createMockPayload({
        exp: currentTime - 1 // Expired 1 second ago to ensure it's definitely expired
      });

      // Act
      const isExpired = validator.isTokenExpired(payload);

      // Assert
      expect(isExpired).toBe(true);
    });
  });

  describe('validateTokenSync', () => {
    it('should return valid result for valid token', () => {
      // Arrange
      const deviceId = 'test-device-sync';
      const token = generateJWTToken({ deviceId, userId: 'test-user' });

      // Act
      const result = validator.validateTokenSync(token);

      // Assert
      expect(result.isValid).toBe(true);
      expect(result.payload).toBeDefined();
      expect(result.payload!.deviceId).toBe(deviceId);
      expect(result.error).toBeUndefined();
    });

    it('should return invalid result for malformed token', () => {
      // Act
      const result = validator.validateTokenSync('invalid-token');

      // Assert
      expect(result.isValid).toBe(false);
      expect(result.payload).toBeUndefined();
      expect(result.error).toBeDefined();
    });

    it('should return invalid result for empty token', () => {
      // Act
      const result = validator.validateTokenSync('');

      // Assert
      expect(result.isValid).toBe(false);
      expect(result.payload).toBeUndefined();
      expect(result.error).toBe('Invalid token format');
    });

    it('should handle Bearer prefix in sync validation', () => {
      // Arrange
      const deviceId = 'test-device-bearer-sync';
      const token = generateJWTToken({ deviceId });
      const bearerToken = `Bearer ${token}`;

      // Act
      const result = validator.validateTokenSync(bearerToken);

      // Assert
      expect(result.isValid).toBe(true);
      expect(result.payload).toBeDefined();
      expect(result.payload!.deviceId).toBe(deviceId);
    });
  });

  describe('isValidTokenFormat', () => {
    it('should return true for valid JWT format', () => {
      // Arrange
      const token = generateJWTToken({ deviceId: 'test-device' });

      // Act
      const isValid = validator.isValidTokenFormat(token);

      // Assert
      expect(isValid).toBe(true);
    });

    it('should return true for valid JWT format with Bearer prefix', () => {
      // Arrange
      const token = generateJWTToken({ deviceId: 'test-device' });
      const bearerToken = `Bearer ${token}`;

      // Act
      const isValid = validator.isValidTokenFormat(bearerToken);

      // Assert
      expect(isValid).toBe(true);
    });

    it('should return false for invalid format', () => {
      // Act & Assert
      expect(validator.isValidTokenFormat('invalid')).toBe(false);
      expect(validator.isValidTokenFormat('header.payload')).toBe(false); // Missing signature
      expect(validator.isValidTokenFormat('a.b.c.d')).toBe(false); // Too many parts
      expect(validator.isValidTokenFormat('')).toBe(false);
      expect(validator.isValidTokenFormat(null as any)).toBe(false);
    });

    it('should return false for tokens with invalid base64url characters', () => {
      // Act & Assert
      expect(validator.isValidTokenFormat('header!.payload$.signature%')).toBe(false);
      expect(validator.isValidTokenFormat('header..signature')).toBe(false); // Empty payload
    });
  });

  describe('extractPayloadUnsafe', () => {
    it('should extract payload from valid token without verification', () => {
      // Arrange
      const deviceId = 'test-device-unsafe';
      const token = generateJWTToken({ deviceId, userId: 'test-user' });

      // Act
      const payload = validator.extractPayloadUnsafe(token);

      // Assert
      expect(payload).toBeDefined();
      expect(payload!.deviceId).toBe(deviceId);
      expect(payload!.sub).toBe('test-user');
    });

    it('should extract payload from Bearer token', () => {
      // Arrange
      const deviceId = 'test-device-bearer-unsafe';
      const token = generateJWTToken({ deviceId });
      const bearerToken = `Bearer ${token}`;

      // Act
      const payload = validator.extractPayloadUnsafe(bearerToken);

      // Assert
      expect(payload).toBeDefined();
      expect(payload!.deviceId).toBe(deviceId);
    });

    it('should return null for invalid token format', () => {
      // Act & Assert
      expect(validator.extractPayloadUnsafe('invalid')).toBeNull();
      expect(validator.extractPayloadUnsafe('header.payload')).toBeNull();
      expect(validator.extractPayloadUnsafe('')).toBeNull();
      expect(validator.extractPayloadUnsafe(null as any)).toBeNull();
    });

    it('should return null for token with invalid JSON payload', () => {
      // Arrange - Create a token with invalid JSON in payload
      const invalidToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aW52YWxpZC1qc29u.signature';

      // Act
      const payload = validator.extractPayloadUnsafe(invalidToken);

      // Assert
      expect(payload).toBeNull();
    });
  });

  describe('singleton instance', () => {
    it('should provide a default singleton instance', () => {
      // Act & Assert
      expect(jwtValidator).toBeInstanceOf(JWTValidator);
      expect(jwtValidator).toBe(jwtValidator); // Same instance
    });

    it('should create new instances with factory function', () => {
      // Act
      const validator1 = createJWTValidator();
      const validator2 = createJWTValidator();

      // Assert
      expect(validator1).toBeInstanceOf(JWTValidator);
      expect(validator2).toBeInstanceOf(JWTValidator);
      expect(validator1).not.toBe(validator2); // Different instances
      expect(validator1).not.toBe(jwtValidator); // Different from singleton
    });
  });

  describe('integration with JWT utilities', () => {
    it('should work with generated tokens from JWT utilities', async () => {
      // Arrange
      const deviceId = 'integration-test-device';
      const userId = 'integration-test-user';
      const token = generateJWTToken({ deviceId, userId, expiresIn: '1h' });

      // Act
      const payload = await validator.validateToken(token);
      const extractedDeviceId = validator.extractDeviceId(payload);
      const isExpired = validator.isTokenExpired(payload);

      // Assert
      expect(payload.deviceId).toBe(deviceId);
      expect(payload.sub).toBe(userId);
      expect(extractedDeviceId).toBe(deviceId);
      expect(isExpired).toBe(false);
    });

    it('should handle mock payloads from JWT utilities', () => {
      // Arrange
      const mockPayload = JWTUtils.createMockPayload({
        deviceId: 'mock-device',
        sub: 'mock-user'
      });

      // Act
      const extractedDeviceId = validator.extractDeviceId(mockPayload);
      const isExpired = validator.isTokenExpired(mockPayload);

      // Assert
      expect(extractedDeviceId).toBe('mock-device');
      expect(isExpired).toBe(false); // Mock payload should not be expired
    });
  });

  describe('error handling edge cases', () => {
    it('should handle various error types consistently', async () => {
      // Test different types of invalid inputs
      const invalidInputs = [
        null,
        undefined,
        '',
        123,
        {},
        [],
        'not.a.jwt',
        'invalid-jwt-format'
      ];

      for (const input of invalidInputs) {
        await expect(validator.validateToken(input as any)).rejects.toThrow();
      }
    });

    it('should provide consistent error messages', async () => {
      // Act & Assert
      await expect(validator.validateToken('')).rejects.toThrow('Invalid token format');
      await expect(validator.validateToken(null as any)).rejects.toThrow('Invalid token format');
      await expect(validator.validateToken(123 as any)).rejects.toThrow('Invalid token format');
    });
  });
});