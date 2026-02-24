/**
 * JWT Validator Property-Based Tests
 * 
 * Property-based tests for the JWTValidator class using fast-check.
 * Tests universal properties that should hold for all valid inputs.
 * 
 * Requirements: 5.1, 5.2, 5.3, 5.4, 5.5
 */

import fc from 'fast-check';
import { JWTValidator, createJWTValidator } from '../../validators/JWTValidator';
import { generateJWTToken, JWTUtils } from '../../utils/jwt';

describe('JWTValidator Property Tests', () => {
  let validator: JWTValidator;

  beforeEach(() => {
    validator = createJWTValidator();
  });

  describe('Property 15: JWT Token Issuance', () => {
    /**
     * **Validates: Requirements 5.1, 5.4**
     * 
     * For any successful authentication, the system should issue a JWT token 
     * containing appropriate claims including device identification for keypair correlation.
     */
    it('should always include required claims in generated tokens', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.record({
            deviceId: fc.string({ minLength: 1, maxLength: 100 }),
            userId: fc.option(fc.string({ minLength: 1, maxLength: 50 }), { nil: undefined }),
            expiresIn: fc.constantFrom('1h', '2h', '24h', '7d')
          }),
          async ({ deviceId, userId, expiresIn }) => {
            // Act - Generate token and validate it
            const options: any = { deviceId, expiresIn };
            if (userId !== undefined) {
              options.userId = userId;
            }
            const token = generateJWTToken(options);
            const payload = await validator.validateToken(token);

            // Assert - Token should contain all required claims
            expect(payload.deviceId).toBe(deviceId);
            expect(payload.sub).toBe(userId || 'anonymous');
            expect(payload.iss).toBe('jwt-auth-system');
            expect(typeof payload.iat).toBe('number');
            expect(typeof payload.exp).toBe('number');
            expect(payload.exp > payload.iat).toBe(true);

            // Device ID should be extractable
            const extractedDeviceId = validator.extractDeviceId(payload);
            expect(extractedDeviceId).toBe(deviceId);
          }
        ),
        { numRuns: 100 }
      );
    });
  });

  describe('Property 16: JWT Validation Priority', () => {
    /**
     * **Validates: Requirements 5.2, 5.3, 5.5**
     * 
     * For any authenticated request, JWT validation should occur before other security checks,
     * and invalid or expired JWTs should cause immediate request rejection.
     */
    it('should consistently validate token structure and expiration', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.record({
            deviceId: fc.string({ minLength: 10, maxLength: 64 }),
            userId: fc.string({ minLength: 1, maxLength: 50 }),
            isExpired: fc.boolean(),
            hasValidStructure: fc.boolean()
          }),
          async ({ deviceId, userId, isExpired, hasValidStructure }) => {
            let token: string;

            if (hasValidStructure) {
              // Create valid token
              const expiresIn = isExpired ? '1ms' : '1h';
              token = generateJWTToken({ deviceId, userId, expiresIn });

              if (isExpired) {
                // Wait for token to expire
                await new Promise(resolve => setTimeout(resolve, 10));
              }
            } else {
              // Create invalid token structure
              token = 'invalid.token.structure';
            }

            // Act & Assert
            if (hasValidStructure && !isExpired) {
              // Should validate successfully
              const payload = await validator.validateToken(token);
              expect(payload.deviceId).toBe(deviceId);
              expect(payload.sub).toBe(userId);
            } else {
              // Should reject invalid or expired tokens
              await expect(validator.validateToken(token)).rejects.toThrow();
            }
          }
        ),
        { numRuns: 50 }
      );
    });
  });

  describe('Device ID Extraction Properties', () => {
    it('should always extract the same device ID that was used to create the token', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.string({ minLength: 1, maxLength: 100 }).filter(s => s.trim().length > 0),
          async (deviceId) => {
            // Arrange
            const token = generateJWTToken({ deviceId });

            // Act
            const payload = await validator.validateToken(token);
            const extractedDeviceId = validator.extractDeviceId(payload);

            // Assert
            expect(extractedDeviceId).toBe(deviceId);
          }
        ),
        { numRuns: 100 }
      );
    });

    it('should handle device IDs with various character sets', () => {
      fc.assert(
        fc.property(
          fc.oneof(
            fc.hexaString({ minLength: 1, maxLength: 64 }),
            fc.string({ minLength: 1, maxLength: 50 }).filter(s => s.trim().length > 0),
            fc.uuid(),
            fc.base64String({ minLength: 1, maxLength: 50 })
          ),
          (deviceId) => {
            // Arrange
            const payload = JWTUtils.createMockPayload({ deviceId });

            // Act
            const extractedDeviceId = validator.extractDeviceId(payload);

            // Assert
            expect(extractedDeviceId).toBe(deviceId);
          }
        ),
        { numRuns: 100 }
      );
    });
  });

  describe('Token Expiration Properties', () => {
    it('should correctly identify expired vs non-expired tokens', () => {
      fc.assert(
        fc.property(
          fc.record({
            currentTime: fc.integer({ min: 1000000000, max: 2000000000 }), // Unix timestamp range
            timeOffset: fc.integer({ min: -7200, max: 7200 }) // ±2 hours
          }),
          ({ currentTime, timeOffset }) => {
            // Arrange
            const expTime = currentTime + timeOffset;
            const payload = JWTUtils.createMockPayload({ exp: expTime });

            // Mock current time for consistent testing
            const originalNow = Date.now;
            Date.now = jest.fn(() => currentTime * 1000);

            try {
              // Act
              const isExpired = validator.isTokenExpired(payload);

              // Assert
              if (timeOffset <= 0) {
                expect(isExpired).toBe(true); // Token is expired or expires now
              } else {
                expect(isExpired).toBe(false); // Token is still valid
              }
            } finally {
              // Restore original Date.now
              Date.now = originalNow;
            }
          }
        ),
        { numRuns: 100 }
      );
    });
  });

  describe('Token Format Validation Properties', () => {
    it('should correctly identify valid JWT format patterns', () => {
      fc.assert(
        fc.property(
          fc.record({
            header: fc.string({ minLength: 10, maxLength: 100 }).map(s => 
              Buffer.from(s).toString('base64url')
            ),
            payload: fc.string({ minLength: 10, maxLength: 200 }).map(s => 
              Buffer.from(s).toString('base64url')
            ),
            signature: fc.string({ minLength: 10, maxLength: 100 }).map(s => 
              Buffer.from(s).toString('base64url')
            ),
            hasBearer: fc.boolean()
          }),
          ({ header, payload, signature, hasBearer }) => {
            // Arrange - Create JWT-like format
            const jwtLike = `${header}.${payload}.${signature}`;
            const token = hasBearer ? `Bearer ${jwtLike}` : jwtLike;

            // Act
            const isValidFormat = validator.isValidTokenFormat(token);

            // Assert - Should recognize JWT format regardless of content validity
            expect(isValidFormat).toBe(true);
          }
        ),
        { numRuns: 100 }
      );
    });

    it('should reject invalid JWT format patterns', () => {
      fc.assert(
        fc.property(
          fc.oneof(
            fc.string({ maxLength: 50 }).filter(s => !s.includes('.')), // No dots
            fc.constant(''), // Empty string
            fc.constant('single-part'), // Single part
            fc.constant('two.parts'), // Two parts only
            fc.constant('too.many.parts.here.invalid'), // Too many parts
            fc.constant('invalid!.chars$.here%') // Invalid base64url chars
          ),
          (invalidToken) => {
            // Act
            const isValidFormat = validator.isValidTokenFormat(invalidToken);

            // Assert
            expect(isValidFormat).toBe(false);
          }
        ),
        { numRuns: 100 }
      );
    });
  });

  describe('Synchronous Validation Properties', () => {
    it('should provide consistent results between async and sync validation for valid tokens', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.record({
            deviceId: fc.string({ minLength: 1, maxLength: 64 }),
            userId: fc.option(fc.string({ minLength: 1, maxLength: 50 }), { nil: undefined })
          }),
          async ({ deviceId, userId }) => {
            // Arrange
            const options: any = { deviceId };
            if (userId !== undefined) {
              options.userId = userId;
            }
            const token = generateJWTToken(options);

            // Act
            const asyncResult = await validator.validateToken(token);
            const syncResult = validator.validateTokenSync(token);

            // Assert - Both should succeed and return same data
            expect(syncResult.isValid).toBe(true);
            expect(syncResult.payload).toBeDefined();
            expect(syncResult.payload!.deviceId).toBe(asyncResult.deviceId);
            expect(syncResult.payload!.sub).toBe(asyncResult.sub);
            expect(syncResult.payload!.iss).toBe(asyncResult.iss);
          }
        ),
        { numRuns: 50 }
      );
    });

    it('should provide consistent error handling between async and sync validation', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.oneof(
            fc.constant(''),
            fc.constant('invalid'),
            fc.constant('not.a.jwt'),
            fc.constant('header.payload'), // Missing signature
            fc.string({ maxLength: 20 }).filter(s => !s.includes('.'))
          ),
          async (invalidToken) => {
            // Act
            let asyncThrew = false;
            try {
              await validator.validateToken(invalidToken);
            } catch {
              asyncThrew = true;
            }

            const syncResult = validator.validateTokenSync(invalidToken);

            // Assert - Both should indicate failure
            expect(asyncThrew).toBe(true);
            expect(syncResult.isValid).toBe(false);
            expect(syncResult.error).toBeDefined();
          }
        ),
        { numRuns: 50 }
      );
    });
  });

  describe('Bearer Token Handling Properties', () => {
    it('should handle Bearer prefix consistently across all methods', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.record({
            deviceId: fc.string({ minLength: 1, maxLength: 64 }),
            hasBearer: fc.boolean()
          }),
          async ({ deviceId, hasBearer }) => {
            // Arrange
            const baseToken = generateJWTToken({ deviceId });
            const token = hasBearer ? `Bearer ${baseToken}` : baseToken;

            // Act
            const asyncPayload = await validator.validateToken(token);
            const syncResult = validator.validateTokenSync(token);
            const isValidFormat = validator.isValidTokenFormat(token);
            const unsafePayload = validator.extractPayloadUnsafe(token);

            // Assert - All methods should handle Bearer prefix consistently
            expect(asyncPayload.deviceId).toBe(deviceId);
            expect(syncResult.isValid).toBe(true);
            expect(syncResult.payload!.deviceId).toBe(deviceId);
            expect(isValidFormat).toBe(true);
            expect(unsafePayload).toBeDefined();
            expect(unsafePayload!.deviceId).toBe(deviceId);
          }
        ),
        { numRuns: 100 }
      );
    });
  });

  describe('Error Message Consistency Properties', () => {
    it('should provide consistent error messages for the same type of invalid input', () => {
      fc.assert(
        fc.property(
          fc.constantFrom('', null, undefined, 123, {}, []),
          (invalidInput) => {
            // Act
            const syncResult1 = validator.validateTokenSync(invalidInput as any);
            const syncResult2 = validator.validateTokenSync(invalidInput as any);

            // Assert - Should provide consistent error messages
            expect(syncResult1.isValid).toBe(false);
            expect(syncResult2.isValid).toBe(false);
            expect(syncResult1.error).toBe(syncResult2.error);
          }
        ),
        { numRuns: 50 }
      );
    });
  });

  describe('Unsafe Payload Extraction Properties', () => {
    it('should extract payload without validation for any valid JWT format', () => {
      fc.assert(
        fc.property(
          fc.record({
            deviceId: fc.string({ minLength: 1, maxLength: 64 }),
            userId: fc.string({ minLength: 1, maxLength: 50 }),
            hasBearer: fc.boolean()
          }),
          ({ deviceId, userId, hasBearer }) => {
            // Arrange
            const baseToken = generateJWTToken({ deviceId, userId });
            const token = hasBearer ? `Bearer ${baseToken}` : baseToken;

            // Act
            const payload = validator.extractPayloadUnsafe(token);

            // Assert - Should extract payload regardless of signature validity
            expect(payload).toBeDefined();
            expect(payload!.deviceId).toBe(deviceId);
            expect(payload!.sub).toBe(userId);
          }
        ),
        { numRuns: 100 }
      );
    });
  });

  describe('Instance Creation Properties', () => {
    it('should create independent validator instances', () => {
      fc.assert(
        fc.property(
          fc.integer({ min: 1, max: 10 }),
          (numInstances) => {
            // Act - Create multiple instances
            const instances = Array.from({ length: numInstances }, () => createJWTValidator());

            // Assert - All should be JWTValidator instances but different objects
            instances.forEach(instance => {
              expect(instance).toBeInstanceOf(JWTValidator);
            });

            // Each instance should be unique
            for (let i = 0; i < instances.length; i++) {
              for (let j = i + 1; j < instances.length; j++) {
                expect(instances[i]).not.toBe(instances[j]);
              }
            }
          }
        ),
        { numRuns: 20 }
      );
    });
  });
});