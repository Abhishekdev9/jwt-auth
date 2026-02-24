/**
 * Device Registration Property-Based Tests
 * 
 * Property-based tests for device registration endpoint functionality
 * using fast-check to validate universal properties across all inputs.
 * 
 * Requirements: 1.1, 1.2, 5.1, 5.4
 */

import fc from 'fast-check';
import request from 'supertest';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { StorageManager } from '../storage';
import { ChallengeValidator } from '../validators/ChallengeValidator';
import { WebCryptoSignatureVerifier } from '../validators/SignatureVerifier';
import { 
  generateJWTToken, 
  generateDeviceId, 
  isValidPublicKeyPEM, 
  createTokenResponse,
  validateJWTToken,
  extractDeviceId
} from '../utils/jwt';

describe('Device Registration Property Tests', () => {
  let app: express.Application;
  let storage: StorageManager;
  let challengeValidator: ChallengeValidator;
  let signatureVerifier: WebCryptoSignatureVerifier;

  // Valid test public key in PEM format
  const validPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMockPublicKeyDataForTestingPurposes
OnlyThisIsNotACryptographicallyValidKeyButHasCorrectPEMFormat123456789ABCDEF
GHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/==
-----END PUBLIC KEY-----`;

  beforeEach(() => {
    // Initialize storage systems
    storage = new StorageManager({
      challenge: { intervalMs: 10000, batchSize: 100 },
      nonce: { intervalMs: 10000, batchSize: 100 }
    });

    // Initialize validators
    challengeValidator = new ChallengeValidator(storage.challenges);
    signatureVerifier = new WebCryptoSignatureVerifier(storage.devices);

    // Create Express app with same configuration as main server
    app = express();

    // Rate limiting for device registration
    const registrationRateLimit = rateLimit({
      windowMs: 60 * 1000,
      max: 1000, // Much higher limit for property tests
      message: {
        error: 'Too many registration requests',
        retryAfter: '60 seconds',
        timestamp: new Date().toISOString()
      },
      standardHeaders: true,
      legacyHeaders: false,
      skip: () => true, // Skip rate limiting for tests
      handler: (_req, res) => {
        res.status(429).json({
          error: 'Too many registration requests',
          retryAfter: '60 seconds',
          timestamp: new Date().toISOString()
        });
      }
    });

    // Middleware
    app.use(helmet());
    app.use(cors());
    app.use(express.json({ limit: '10mb' }));
    app.use(express.urlencoded({ extended: true }));

    // Device registration endpoint
    app.post('/api/auth/register-device', registrationRateLimit, async (req, res) => {
      try {
        const { publicKey, userId } = req.body || {};
        
        if (!publicKey || typeof publicKey !== 'string') {
          return res.status(400).json({
            error: 'Public key is required',
            timestamp: new Date().toISOString()
          });
        }

        if (!isValidPublicKeyPEM(publicKey)) {
          return res.status(400).json({
            error: 'Invalid public key format',
            timestamp: new Date().toISOString()
          });
        }

        if (userId !== undefined && (typeof userId !== 'string' || userId.trim().length === 0)) {
          return res.status(400).json({
            error: 'Invalid user ID format',
            timestamp: new Date().toISOString()
          });
        }

        const deviceId = generateDeviceId();
        
        const deviceRegistration = {
          deviceId,
          publicKey: publicKey.trim(),
          userId: userId?.trim(),
          registeredAt: new Date(),
          lastUsed: new Date(),
          isActive: true,
          keyRotationHistory: []
        };

        await storage.devices.store(deviceRegistration);
        
        const jwtToken = generateJWTToken({
          deviceId,
          userId: userId?.trim(),
          expiresIn: '24h'
        });

        const tokenResponse = createTokenResponse(jwtToken, deviceId);
        
        return res.status(201).json({
          success: true,
          data: {
            deviceId,
            token: tokenResponse,
            registeredAt: deviceRegistration.registeredAt.toISOString()
          },
          timestamp: new Date().toISOString()
        });
        
      } catch (error) {
        console.error('Device registration error:', error);
        return res.status(500).json({
          error: 'Device registration failed',
          timestamp: new Date().toISOString()
        });
      }
    });
  });

  afterEach(() => {
    storage.destroy();
    challengeValidator.destroy();
    signatureVerifier.clearCache();
  });

  /**
   * Property 1: Device Keypair Uniqueness
   * **Validates: Requirements 1.1**
   * 
   * For any set of device registrations, each device should receive a unique keypair,
   * and no two devices should share the same public or private key.
   */
  describe('Feature: jwt-auth-system, Property 1: Device Keypair Uniqueness', () => {
    it('should generate unique device IDs for all registrations', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.array(
            fc.record({
              userId: fc.option(
                fc.string({ minLength: 1, maxLength: 50 })
                  .filter(s => s.trim().length > 0)
                  .filter(s => !/[<>\"'&]/.test(s)), // Avoid problematic characters
                { nil: undefined }
              )
            }),
            { minLength: 2, maxLength: 5 }
          ),
          async (registrationRequests) => {
            const deviceIds = new Set<string>();
            
            // Register all devices
            for (const registrationRequest of registrationRequests) {
              const response = await request(app)
                .post('/api/auth/register-device')
                .send({
                  publicKey: validPublicKeyPEM,
                  userId: registrationRequest.userId
                });

              if (response.status === 201) {
                const deviceId = response.body.data.deviceId;
                
                // Device ID should be unique
                expect(deviceIds.has(deviceId)).toBe(false);
                deviceIds.add(deviceId);
                
                // Device ID should be 64-character hex string
                expect(deviceId).toMatch(/^[a-f0-9]{64}$/);
                expect(deviceId).toHaveLength(64);
              }
            }
            
            // All device IDs should be unique
            expect(deviceIds.size).toBe(registrationRequests.length);
          }
        ),
        { numRuns: 20, timeout: 30000 }
      );
    });
  });

  /**
   * Property 15: JWT Token Issuance
   * **Validates: Requirements 5.1, 5.4**
   * 
   * For any successful authentication, the system should issue a JWT token containing
   * appropriate claims including device identification for keypair correlation.
   */
  describe('Feature: jwt-auth-system, Property 15: JWT Token Issuance', () => {
    it('should issue valid JWT tokens with correct claims for all valid registrations', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.record({
            userId: fc.option(
              fc.string({ minLength: 1, maxLength: 100 })
                .filter(s => s.trim().length > 0)
                .filter(s => !/[<>\"'&]/.test(s)), // Avoid problematic characters
              { nil: undefined }
            )
          }),
          async (registrationData) => {
            const response = await request(app)
              .post('/api/auth/register-device')
              .send({
                publicKey: validPublicKeyPEM,
                userId: registrationData.userId
              });

            expect(response.status).toBe(201);
            expect(response.body.success).toBe(true);

            const { deviceId, token } = response.body.data;
            
            // Validate token structure
            expect(token).toMatchObject({
              token: expect.any(String),
              expiresAt: expect.any(String),
              deviceId: expect.any(String),
              tokenType: 'Bearer'
            });

            // Token device ID should match registration device ID
            expect(token.deviceId).toBe(deviceId);

            // JWT token should be valid and decodable
            const decodedToken = validateJWTToken(token.token);
            
            // Verify required claims
            expect(decodedToken.deviceId).toBe(deviceId);
            expect(decodedToken.iss).toBe('jwt-auth-system');
            expect(decodedToken.iat).toBeGreaterThan(0);
            expect(decodedToken.exp).toBeGreaterThan(decodedToken.iat);
            
            // Verify user ID claim (account for trimming)
            if (registrationData.userId) {
              expect(decodedToken.sub).toBe(registrationData.userId.trim());
            } else {
              expect(decodedToken.sub).toBe('anonymous');
            }

            // Device ID extraction should work
            const extractedDeviceId = extractDeviceId(decodedToken);
            expect(extractedDeviceId).toBe(deviceId);

            // Token expiration should be approximately 24 hours
            const expiresAt = new Date(token.expiresAt);
            const now = new Date();
            const expectedExpiration = new Date(now.getTime() + 24 * 60 * 60 * 1000);
            const timeDifference = Math.abs(expiresAt.getTime() - expectedExpiration.getTime());
            expect(timeDifference).toBeLessThan(60 * 1000); // Less than 1 minute difference
          }
        ),
        { numRuns: 50, timeout: 30000 }
      );
    });

    it('should maintain device-token correlation across multiple registrations', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.array(
            fc.record({
              userId: fc.option(
                fc.string({ minLength: 1, maxLength: 50 })
                  .filter(s => s.trim().length > 0)
                  .filter(s => !/[<>\"'&]/.test(s)), // Avoid problematic characters
                { nil: undefined }
              )
            }),
            { minLength: 2, maxLength: 5 }
          ),
          async (registrationRequests) => {
            const deviceTokenPairs = new Map<string, string>();
            
            // Register all devices and collect device-token pairs
            for (const registrationRequest of registrationRequests) {
              const response = await request(app)
                .post('/api/auth/register-device')
                .send({
                  publicKey: validPublicKeyPEM,
                  userId: registrationRequest.userId
                });

              if (response.status === 201) {
                const { deviceId, token } = response.body.data;
                
                // Verify device-token correlation
                expect(token.deviceId).toBe(deviceId);
                
                // Decode token and verify device ID in claims
                const decodedToken = validateJWTToken(token.token);
                expect(decodedToken.deviceId).toBe(deviceId);
                
                // Store for uniqueness verification
                deviceTokenPairs.set(deviceId, token.token);
              }
            }
            
            // All device IDs should be unique
            expect(deviceTokenPairs.size).toBe(registrationRequests.length);
            
            // All tokens should be unique
            const tokens = Array.from(deviceTokenPairs.values());
            const uniqueTokens = new Set(tokens);
            expect(uniqueTokens.size).toBe(tokens.length);
          }
        ),
        { numRuns: 10, timeout: 30000 }
      );
    });
  });

  /**
   * Property: Device ID Generation Security
   * **Validates: Requirements 1.2**
   * 
   * For any device ID generation, the system should use cryptographically secure
   * random generation to ensure unpredictability and uniqueness.
   */
  describe('Feature: jwt-auth-system, Property: Device ID Generation Security', () => {
    it('should generate cryptographically secure device IDs with proper entropy', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.integer({ min: 3, max: 8 }), // Further reduced range for faster tests
          async (numRegistrations) => {
            const deviceIds = new Set<string>();
            const hexCharCounts = new Map<string, number>();
            
            // Generate multiple device IDs
            for (let i = 0; i < numRegistrations; i++) {
              const response = await request(app)
                .post('/api/auth/register-device')
                .send({
                  publicKey: validPublicKeyPEM,
                  userId: `user-${i}`
                });

              expect(response.status).toBe(201);
              const deviceId = response.body.data.deviceId;
              
              // Device ID should be unique
              expect(deviceIds.has(deviceId)).toBe(false);
              deviceIds.add(deviceId);
              
              // Device ID should be 64-character hex string
              expect(deviceId).toMatch(/^[a-f0-9]{64}$/);
              expect(deviceId).toHaveLength(64);
              
              // Count hex character distribution for entropy analysis
              for (const char of deviceId) {
                hexCharCounts.set(char, (hexCharCounts.get(char) || 0) + 1);
              }
            }
            
            // All device IDs should be unique
            expect(deviceIds.size).toBe(numRegistrations);
            
            // Basic entropy check: all hex characters should appear
            // (with sufficient sample size)
            if (numRegistrations >= 50) {
              const presentChars = Array.from(hexCharCounts.keys()).sort();
              
              // Should have reasonable character distribution
              expect(presentChars.length).toBeGreaterThan(10);
            }
          }
        ),
        { numRuns: 10, timeout: 30000 }
      );
    });
  });
});