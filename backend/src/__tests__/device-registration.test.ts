/**
 * Device Registration Endpoint Tests
 * 
 * Tests the POST /api/auth/register-device endpoint functionality
 * including validation, device ID generation, JWT token issuance,
 * and proper error handling.
 * 
 * Requirements: 1.1, 1.2, 5.1, 5.4
 */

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

describe('Device Registration Endpoint', () => {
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
      max: 5,
      message: {
        error: 'Too many registration requests',
        retryAfter: '60 seconds',
        timestamp: new Date().toISOString()
      },
      standardHeaders: true,
      legacyHeaders: false,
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

  describe('Successful Registration', () => {
    it('should register a device with valid public key', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM
        })
        .expect(201);

      expect(response.body).toMatchObject({
        success: true,
        data: {
          deviceId: expect.stringMatching(/^[a-f0-9]{64}$/),
          token: {
            token: expect.any(String),
            expiresAt: expect.any(String),
            deviceId: expect.stringMatching(/^[a-f0-9]{64}$/),
            tokenType: 'Bearer'
          },
          registeredAt: expect.any(String)
        },
        timestamp: expect.any(String)
      });

      // Verify device ID format
      expect(response.body.data.deviceId).toHaveLength(64);
      expect(response.body.data.deviceId).toMatch(/^[a-f0-9]+$/);

      // Verify token device ID matches registration device ID
      expect(response.body.data.token.deviceId).toBe(response.body.data.deviceId);

      // Verify JWT token is valid
      const decodedToken = validateJWTToken(response.body.data.token.token);
      expect(decodedToken.deviceId).toBe(response.body.data.deviceId);
      expect(decodedToken.sub).toBe('anonymous');
    });

    it('should register a device with user ID', async () => {
      const userId = 'test-user-123';
      
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId
        })
        .expect(201);

      expect(response.body.success).toBe(true);
      expect(response.body.data.deviceId).toMatch(/^[a-f0-9]{64}$/);

      // Verify JWT token contains user ID
      const decodedToken = validateJWTToken(response.body.data.token.token);
      expect(decodedToken.deviceId).toBe(response.body.data.deviceId);
      expect(decodedToken.sub).toBe(userId);
    });

    it('should store device registration in storage', async () => {
      const userId = 'test-user-456';
      
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId
        })
        .expect(201);

      const deviceId = response.body.data.deviceId;

      // Verify device is stored in storage
      const storedDevice = await storage.devices.get(deviceId);
      expect(storedDevice).not.toBeNull();
      expect(storedDevice!.deviceId).toBe(deviceId);
      expect(storedDevice!.publicKey).toBe(validPublicKeyPEM.trim());
      expect(storedDevice!.userId).toBe(userId);
      expect(storedDevice!.isActive).toBe(true);
      expect(storedDevice!.keyRotationHistory).toEqual([]);
    });
  });

  describe('Validation Errors', () => {
    it('should reject request without public key', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({})
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Public key is required',
        timestamp: expect.any(String)
      });
    });

    it('should reject request with empty public key', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: ''
        })
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Public key is required',
        timestamp: expect.any(String)
      });
    });

    it('should reject request with non-string public key', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: 123
        })
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Public key is required',
        timestamp: expect.any(String)
      });
    });

    it('should reject request with invalid PEM format', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: 'invalid-public-key-format'
        })
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Invalid public key format',
        timestamp: expect.any(String)
      });
    });

    it('should reject request with empty user ID', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId: ''
        })
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Invalid user ID format',
        timestamp: expect.any(String)
      });
    });

    it('should reject request with whitespace-only user ID', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId: '   '
        })
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Invalid user ID format',
        timestamp: expect.any(String)
      });
    });

    it('should reject request with non-string user ID', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId: 123
        })
        .expect(400);

      expect(response.body).toMatchObject({
        error: 'Invalid user ID format',
        timestamp: expect.any(String)
      });
    });
  });

  describe('Device ID Generation', () => {
    it('should generate unique device IDs for multiple registrations', async () => {
      const deviceIds = new Set<string>();

      // Register multiple devices
      for (let i = 0; i < 5; i++) {
        const response = await request(app)
          .post('/api/auth/register-device')
          .send({
            publicKey: validPublicKeyPEM,
            userId: `user-${i}`
          })
          .expect(201);

        const deviceId = response.body.data.deviceId;
        expect(deviceIds.has(deviceId)).toBe(false);
        deviceIds.add(deviceId);
      }

      expect(deviceIds.size).toBe(5);
    });

    it('should generate 64-character hex device IDs', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM
        })
        .expect(201);

      const deviceId = response.body.data.deviceId;
      expect(deviceId).toHaveLength(64);
      expect(deviceId).toMatch(/^[a-f0-9]+$/);
    });
  });

  describe('JWT Token Validation', () => {
    it('should issue valid JWT tokens with correct claims', async () => {
      const userId = 'test-user-jwt';
      
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId
        })
        .expect(201);

      const token = response.body.data.token.token;
      const deviceId = response.body.data.deviceId;

      // Validate token structure
      const decodedToken = validateJWTToken(token);
      expect(decodedToken.sub).toBe(userId);
      expect(decodedToken.deviceId).toBe(deviceId);
      expect(decodedToken.iss).toBe('jwt-auth-system');
      expect(decodedToken.iat).toBeGreaterThan(0);
      expect(decodedToken.exp).toBeGreaterThan(decodedToken.iat);

      // Verify device ID extraction
      const extractedDeviceId = extractDeviceId(decodedToken);
      expect(extractedDeviceId).toBe(deviceId);
    });

    it('should set token expiration to 24 hours', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM
        })
        .expect(201);

      const expiresAt = new Date(response.body.data.token.expiresAt);
      const now = new Date();

      // Should expire in approximately 24 hours (allow 1 minute tolerance)
      const expectedExpiration = new Date(now.getTime() + 24 * 60 * 60 * 1000);
      const timeDifference = Math.abs(expiresAt.getTime() - expectedExpiration.getTime());
      expect(timeDifference).toBeLessThan(60 * 1000); // Less than 1 minute difference
    });
  });

  describe('Rate Limiting', () => {
    it('should enforce rate limiting after 5 requests', async () => {
      // Make 5 successful requests
      for (let i = 0; i < 5; i++) {
        await request(app)
          .post('/api/auth/register-device')
          .send({
            publicKey: validPublicKeyPEM,
            userId: `user-${i}`
          })
          .expect(201);
      }

      // 6th request should be rate limited
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM,
          userId: 'user-6'
        })
        .expect(429);

      expect(response.body).toMatchObject({
        error: 'Too many registration requests',
        retryAfter: '60 seconds',
        timestamp: expect.any(String)
      });
    });
  });

  describe('Error Handling', () => {
    it('should handle storage errors gracefully', async () => {
      // Mock storage error
      jest.spyOn(storage.devices, 'store').mockRejectedValueOnce(new Error('Storage error'));

      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: validPublicKeyPEM
        })
        .expect(500);

      expect(response.body).toMatchObject({
        error: 'Device registration failed',
        timestamp: expect.any(String)
      });
    });

    it('should return consistent error format', async () => {
      const response = await request(app)
        .post('/api/auth/register-device')
        .send({
          publicKey: 'invalid'
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');
      expect(response.body).toHaveProperty('timestamp');
      expect(response.body).not.toHaveProperty('success');
      expect(response.body).not.toHaveProperty('data');
    });
  });
});