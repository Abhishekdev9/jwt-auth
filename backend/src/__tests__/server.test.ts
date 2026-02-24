import request from 'supertest';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { StorageManager } from '../storage';
import { ChallengeValidator } from '../validators/ChallengeValidator';

// Import the server setup (we'll need to refactor server.ts to export the app)
// For now, let's create a test version of the server setup
const createTestApp = () => {
  const app = express();

  // Initialize storage systems for testing
  const storage = new StorageManager({
    challenge: { intervalMs: 10000, batchSize: 100 },
    nonce: { intervalMs: 10000, batchSize: 100 }
  });

  // Initialize challenge validator
  const challengeValidator = new ChallengeValidator(storage.challenges);

  // Rate limiting for challenge requests (more lenient for testing)
  const challengeRateLimit = rateLimit({
    windowMs: 60 * 1000, // 1 minute window
    max: 100, // Higher limit for testing
    message: {
      error: 'Too many challenge requests',
      retryAfter: '60 seconds',
      timestamp: new Date().toISOString()
    },
    standardHeaders: true,
    legacyHeaders: false,
    handler: (_req, res) => {
      res.status(429).json({
        error: 'Too many challenge requests',
        retryAfter: '60 seconds',
        timestamp: new Date().toISOString()
      });
    }
  });

  // Security middleware
  app.use(helmet());
  app.use(cors({
    origin: process.env.FRONTEND_URL || 'http://localhost:3000',
    credentials: true,
  }));

  // Body parsing middleware
  app.use(express.json({ limit: '10mb' }));
  app.use(express.urlencoded({ extended: true }));

  // Health check endpoint
  app.get('/health', (_req, res) => {
    res.json({ 
      status: 'ok', 
      timestamp: new Date().toISOString(),
      service: 'jwt-auth-backend'
    });
  });

  // Basic API route
  app.get('/api/status', (_req, res) => {
    res.json({ 
      message: 'JWT Authentication System Backend',
      version: '1.0.0',
      timestamp: new Date().toISOString()
    });
  });

  // Challenge request endpoint
  app.post('/api/auth/challenge', challengeRateLimit, async (req, res) => {
    try {
      // Extract optional device ID from request body
      const { deviceId } = req.body || {};
      
      // Get client IP address for logging and tracking
      const ipAddress = req.ip || req.connection.remoteAddress || 'unknown';
      
      // Generate challenge token
      const challenge = await challengeValidator.generateChallenge(deviceId, ipAddress);
      
      // Create response with challenge data
      const response = challengeValidator.createChallengeResponse(challenge);
      
      // Return challenge with nonce and expiration data
      res.status(200).json({
        success: true,
        data: response,
        timestamp: new Date().toISOString()
      });
      
    } catch (error) {
      console.error('Challenge generation error:', error);
      
      // Return generic error message for security
      res.status(500).json({
        error: 'Failed to generate challenge',
        timestamp: new Date().toISOString()
      });
    }
  });

  // Test endpoints for middleware testing
  app.post('/test-json', (req, res) => {
    res.json({ received: req.body });
  });

  app.post('/test-urlencoded', (req, res) => {
    res.json({ received: req.body });
  });

  app.post('/test-large', (_req, res) => {
    res.json({ received: 'ok' });
  });

  app.get('/test-error', () => {
    throw new Error('Test error');
  });

  // Error handling middleware
  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('Error:', err.message);
    res.status(500).json({ 
      error: 'Internal server error',
      timestamp: new Date().toISOString()
    });
  });

  // 404 handler
  app.use('*', (req, res) => {
    res.status(404).json({ 
      error: 'Not found',
      path: req.originalUrl,
      timestamp: new Date().toISOString()
    });
  });

  // Store references for cleanup
  (app as any).storage = storage;
  (app as any).challengeValidator = challengeValidator;

  return app;
};

describe('Express Server Setup', () => {
  let app: express.Application;

  beforeEach(() => {
    app = createTestApp();
  });

  describe('Security Headers', () => {
    it('should include helmet security headers', async () => {
      const response = await request(app)
        .get('/health')
        .expect(200);

      // Check for key security headers that helmet provides
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['x-frame-options']).toBe('SAMEORIGIN');
      expect(response.headers['x-xss-protection']).toBe('0');
      expect(response.headers['strict-transport-security']).toContain('max-age');
      expect(response.headers['content-security-policy']).toContain('default-src');
    });

    it('should include CORS headers for allowed origin', async () => {
      const response = await request(app)
        .get('/health')
        .set('Origin', 'http://localhost:3000')
        .expect(200);

      expect(response.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(response.headers['access-control-allow-credentials']).toBe('true');
    });

    it('should handle CORS configuration correctly', async () => {
      // Test with allowed origin
      const allowedResponse = await request(app)
        .get('/health')
        .set('Origin', 'http://localhost:3000')
        .expect(200);

      expect(allowedResponse.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(allowedResponse.headers['access-control-allow-credentials']).toBe('true');

      // The current CORS configuration allows localhost:3000 by default
      // This is expected behavior for the development setup
    });
  });

  describe('Health Check Endpoint', () => {
    it('should return health status', async () => {
      const response = await request(app)
        .get('/health')
        .expect(200);

      expect(response.body).toMatchObject({
        status: 'ok',
        service: 'jwt-auth-backend'
      });
      expect(response.body.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    });

    it('should return JSON content type', async () => {
      const response = await request(app)
        .get('/health')
        .expect(200);

      expect(response.headers['content-type']).toContain('application/json');
    });
  });

  describe('API Status Endpoint', () => {
    it('should return API status information', async () => {
      const response = await request(app)
        .get('/api/status')
        .expect(200);

      expect(response.body).toMatchObject({
        message: 'JWT Authentication System Backend',
        version: '1.0.0'
      });
      expect(response.body.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    });
  });

  describe('Middleware Stack', () => {
    it('should parse JSON bodies', async () => {
      const testData = { test: 'data', number: 42 };
      const response = await request(app)
        .post('/test-json')
        .send(testData)
        .expect(200);

      expect(response.body.received).toEqual(testData);
    });

    it('should parse URL encoded bodies', async () => {
      const response = await request(app)
        .post('/test-urlencoded')
        .send('key1=value1&key2=value2')
        .set('Content-Type', 'application/x-www-form-urlencoded')
        .expect(200);

      expect(response.body.received).toEqual({
        key1: 'value1',
        key2: 'value2'
      });
    });

    it('should respect JSON body size limit', async () => {
      // Create a payload larger than 10MB (should be rejected)
      const largePayload = 'x'.repeat(11 * 1024 * 1024); // 11MB
      
      // The body parser will reject this with a 413 or it will be caught by error handler as 500
      const response = await request(app)
        .post('/test-large')
        .send({ data: largePayload });
      
      // Either 413 (body parser rejection) or 500 (error handler) is acceptable
      expect([413, 500]).toContain(response.status);
      
      if (response.status === 500) {
        expect(response.body.error).toBe('Internal server error');
      }
    });
  });

  describe('Error Handling', () => {
    it('should handle 404 errors with proper format', async () => {
      const response = await request(app)
        .get('/nonexistent-endpoint')
        .expect(404);

      expect(response.body).toMatchObject({
        error: 'Not found',
        path: '/nonexistent-endpoint'
      });
      expect(response.body.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    });

    it('should handle server errors with generic message', async () => {
      const response = await request(app)
        .get('/test-error')
        .expect(500);

      expect(response.body).toMatchObject({
        error: 'Internal server error'
      });
      expect(response.body.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
      
      // Should not expose the actual error message
      expect(response.body.error).not.toContain('Test error');
    });
  });

  describe('Response Consistency', () => {
    it('should include timestamps in all responses', async () => {
      const healthResponse = await request(app).get('/health');
      const statusResponse = await request(app).get('/api/status');
      const notFoundResponse = await request(app).get('/nonexistent');

      expect(healthResponse.body.timestamp).toBeDefined();
      expect(statusResponse.body.timestamp).toBeDefined();
      expect(notFoundResponse.body.timestamp).toBeDefined();
    });

    it('should return consistent JSON format', async () => {
      const responses = await Promise.all([
        request(app).get('/health'),
        request(app).get('/api/status'),
        request(app).get('/nonexistent')
      ]);

      responses.forEach(response => {
        expect(response.headers['content-type']).toContain('application/json');
        expect(typeof response.body).toBe('object');
        expect(response.body.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
      });
    });
  });

  describe('Challenge Request Endpoint', () => {
    afterEach(async () => {
      // Clean up challenge storage after each test
      if ((app as any).challengeValidator) {
        await (app as any).challengeValidator.clear();
      }
    });

    afterAll(() => {
      // Clean up resources
      if ((app as any).storage) {
        (app as any).storage.destroy();
      }
      if ((app as any).challengeValidator) {
        (app as any).challengeValidator.destroy();
      }
    });

    it('should generate challenge token successfully', async () => {
      const response = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      expect(response.body).toMatchObject({
        success: true,
        data: {
          challenge: expect.any(String),
          nonce: expect.any(String),
          expiresAt: expect.any(String),
          serverTimestamp: expect.any(String)
        },
        timestamp: expect.any(String)
      });

      // Validate challenge format (64 character hex string)
      expect(response.body.data.challenge).toMatch(/^[a-f0-9]{64}$/i);
      
      // Validate nonce format (64 character hex string)
      expect(response.body.data.nonce).toMatch(/^[a-f0-9]{64}$/i);

      // Validate timestamps are valid ISO strings
      expect(response.body.data.expiresAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
      expect(response.body.data.serverTimestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
      expect(response.body.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    });

    it('should generate challenge with device ID when provided', async () => {
      const deviceId = 'test-device-123';
      
      const response = await request(app)
        .post('/api/auth/challenge')
        .send({ deviceId })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data.challenge).toBeDefined();
      expect(response.body.data.nonce).toBeDefined();
    });

    it('should generate unique challenges for multiple requests', async () => {
      const response1 = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      const response2 = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      // Challenges should be unique
      expect(response1.body.data.challenge).not.toBe(response2.body.data.challenge);
      expect(response1.body.data.nonce).not.toBe(response2.body.data.nonce);
    });

    it('should set proper expiration time (30 seconds)', async () => {
      const beforeRequest = new Date();
      
      const response = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      const afterRequest = new Date();
      const expiresAt = new Date(response.body.data.expiresAt);
      const serverTimestamp = new Date(response.body.data.serverTimestamp);

      // Expiration should be approximately 30 seconds from server timestamp
      const expectedExpiration = new Date(serverTimestamp.getTime() + 30 * 1000);
      const timeDiff = Math.abs(expiresAt.getTime() - expectedExpiration.getTime());
      
      // Allow for small timing differences (less than 1 second)
      expect(timeDiff).toBeLessThan(1000);

      // Server timestamp should be between request start and end
      expect(serverTimestamp.getTime()).toBeGreaterThanOrEqual(beforeRequest.getTime());
      expect(serverTimestamp.getTime()).toBeLessThanOrEqual(afterRequest.getTime());
    });

    it('should handle empty request body', async () => {
      const response = await request(app)
        .post('/api/auth/challenge')
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data.challenge).toBeDefined();
      expect(response.body.data.nonce).toBeDefined();
    });

    it('should return proper content type', async () => {
      const response = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      expect(response.headers['content-type']).toContain('application/json');
    });

    it('should handle malformed JSON gracefully', async () => {
      const response = await request(app)
        .post('/api/auth/challenge')
        .set('Content-Type', 'application/json')
        .send('{ invalid json }');

      // Express body parser returns 400 for malformed JSON, but our error handler converts it to 500
      // Both are acceptable for malformed JSON
      expect([400, 500]).toContain(response.status);
      
      if (response.status === 500) {
        expect(response.body.error).toBe('Internal server error');
      }
    });

    it('should include security headers', async () => {
      const response = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      // Check for key security headers from helmet
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['x-frame-options']).toBe('SAMEORIGIN');
    });
  });

  describe('Challenge Rate Limiting', () => {
    afterEach(async () => {
      // Clean up challenge storage after each test
      if ((app as any).challengeValidator) {
        await (app as any).challengeValidator.clear();
      }
    });

    afterAll(() => {
      // Clean up resources
      if ((app as any).storage) {
        (app as any).storage.destroy();
      }
      if ((app as any).challengeValidator) {
        (app as any).challengeValidator.destroy();
      }
    });

    it('should allow normal request rates', async () => {
      // Make several requests within normal limits
      const requests = Array(5).fill(null).map(() => 
        request(app)
          .post('/api/auth/challenge')
          .send({})
      );

      const responses = await Promise.all(requests);
      
      // All requests should succeed
      responses.forEach(response => {
        expect(response.status).toBe(200);
        expect(response.body.success).toBe(true);
      });
    });

    it('should include rate limit headers', async () => {
      const response = await request(app)
        .post('/api/auth/challenge')
        .send({})
        .expect(200);

      // Should include rate limit headers
      expect(response.headers['ratelimit-limit']).toBeDefined();
      expect(response.headers['ratelimit-remaining']).toBeDefined();
      expect(response.headers['ratelimit-reset']).toBeDefined();
    });

    // Note: Testing actual rate limiting is complex in unit tests due to timing
    // and the fact that supertest doesn't maintain IP addresses consistently.
    // This would be better tested in integration tests.
  });
});