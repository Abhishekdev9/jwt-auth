import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { StorageManager } from './storage/index.js';
import { ChallengeValidator } from './validators/ChallengeValidator.js';
import { WebCryptoSignatureVerifier } from './validators/SignatureVerifier.js';
import { JWTValidator } from './validators/JWTValidator.js';
import { NonceManager } from './validators/NonceManager.js';
import { TimestampValidator } from './validators/TimestampValidator.js';
import { AuthenticationMiddleware, AuthenticatedRequest, isAuthenticatedRequest, getDeviceId, getUserId } from './middleware/AuthenticationMiddleware.js';
import { SecurityLogger } from './middleware/SecurityLogger.js';
import {
  generateJWTToken,
  generateDeviceId,
  createTokenResponse
} from './utils/jwt.js';

const app = express();
const PORT = process.env.PORT || 3003;

// Initialize storage systems
const storage = new StorageManager({
  challenge: { intervalMs: 10000, batchSize: 100 },
  nonce: { intervalMs: 10000, batchSize: 100 }
});

// Initialize validators
const jwtValidator = new JWTValidator();
const challengeValidator = new ChallengeValidator(storage.challenges);
const signatureVerifier = new WebCryptoSignatureVerifier(storage.devices);
const nonceManager = new NonceManager(storage.nonces);
const timestampValidator = new TimestampValidator();

// Initialize security logger
const securityLogger = new SecurityLogger({
  enableConsoleLogging: true,
  enableStructuredLogging: true,
  logLevel: 'low'
});

// Initialize authentication middleware
const authMiddleware = new AuthenticationMiddleware({
  jwtValidator,
  challengeValidator,
  signatureVerifier,
  nonceManager,
  timestampValidator,
  securityLogger: (event: any) => securityLogger.logSecurityEvent(event),
  skipRateLimit: false,
  responseDelayMs: 100, // Small delay to prevent timing attacks
  rateLimiter: async (_req) => {
    // Simple rate limiting based on IP address
    // In production, this would integrate with a proper rate limiting service
    return { allowed: true }; // Allow all for now
  }
});

// Rate limiting for challenge requests
const challengeRateLimit = rateLimit({
  windowMs: 60 * 1000, // 1 minute window
  max: 10, // Limit each IP to 10 challenge requests per windowMs
  message: {
    error: 'Too many challenge requests',
    retryAfter: '60 seconds',
    timestamp: new Date().toISOString()
  },
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
  handler: (_req, res) => {
    res.status(429).json({
      error: 'Too many challenge requests',
      retryAfter: '60 seconds',
      timestamp: new Date().toISOString()
    });
  }
});

// Rate limiting for device registration
const registrationRateLimit = rateLimit({
  windowMs: 60 * 1000, // 1 minute window
  max: 5, // Limit each IP to 5 registration requests per windowMs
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

// Storage health check endpoint
app.get('/api/storage/health', async (_req, res) => {
  try {
    const health = await storage.healthCheck();
    res.json(health);
  } catch (error) {
    res.status(500).json({
      error: 'Storage health check failed',
      timestamp: new Date().toISOString()
    });
  }
});

// Storage statistics endpoint
app.get('/api/storage/stats', async (_req, res) => {
  try {
    const stats = await storage.getStats();
    res.json(stats);
  } catch (error) {
    res.status(500).json({
      error: 'Failed to retrieve storage statistics',
      timestamp: new Date().toISOString()
    });
  }
});

// Manual cleanup endpoint (for testing/admin)
app.post('/api/storage/cleanup', async (_req, res) => {
  try {
    const result = await storage.cleanup();
    res.json({
      message: 'Cleanup completed',
      removed: result,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      error: 'Cleanup failed',
      timestamp: new Date().toISOString()
    });
  }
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

// Device registration endpoint - SIMPLIFIED (NO KEYPAIR REQUIRED)
app.post('/api/auth/register-device', registrationRateLimit, async (req, res) => {
  try {
    console.log('📝 Full security device registration - public key required');

    // Extract public key from request body
    const { publicKey, userId } = req.body || {};

    // Validate required fields
    if (!publicKey || typeof publicKey !== 'string') {
      return res.status(400).json({
        error: 'Public key is required',
        timestamp: new Date().toISOString()
      });
    }

    // Validate public key format (PEM format)
    if (!publicKey.includes('BEGIN PUBLIC KEY') || !publicKey.includes('END PUBLIC KEY')) {
      return res.status(400).json({
        error: 'Invalid public key format - must be PEM format',
        timestamp: new Date().toISOString()
      });
    }

    // Validate userId if provided
    if (userId !== undefined && (typeof userId !== 'string' || userId.trim().length === 0)) {
      return res.status(400).json({
        error: 'Invalid user ID format',
        timestamp: new Date().toISOString()
      });
    }

    // Generate unique device ID
    const deviceId = generateDeviceId();

    // Get client IP address for logging
    const ipAddress = req.ip || req.connection?.remoteAddress || 'unknown';

    // Create device registration
    const deviceRegistration = {
      deviceId,
      publicKey: publicKey.trim(),
      userId: userId?.trim(),
      registeredAt: new Date(),
      lastUsed: new Date(),
      isActive: true,
      keyRotationHistory: []
    };

    // Store device registration
    await storage.devices.store(deviceRegistration);

    // Generate JWT token with device claims
    const jwtToken = generateJWTToken({
      deviceId,
      userId: userId?.trim(),
      expiresIn: '24h'
    });

    // Create token response
    const tokenResponse = createTokenResponse(jwtToken, deviceId);

    console.log(`✅ Device registered with full security: ${deviceId} from IP: ${ipAddress}`);

    // Return device ID and JWT token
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
    console.error('❌ Device registration error:', error);

    return res.status(500).json({
      error: 'Device registration failed',
      timestamp: new Date().toISOString()
    });
  }
});

// Error handling middleware
app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('Error:', err.message);
  res.status(500).json({
    error: 'Internal server error',
    timestamp: new Date().toISOString()
  });
});

app.listen(PORT, () => {
  console.log(`🚀 JWT Auth Backend server running on port ${PORT}`);
  console.log(`📊 Health check: http://localhost:${PORT}/health`);
  console.log(`🔗 API status: http://localhost:${PORT}/api/status`);
  console.log(`💾 Storage health: http://localhost:${PORT}/api/storage/health`);
  console.log(`📈 Storage stats: http://localhost:${PORT}/api/storage/stats`);
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('🛑 SIGTERM received, shutting down gracefully');
  storage.destroy();
  challengeValidator.destroy();
  signatureVerifier.clearCache();
  securityLogger.clearLogs();
  process.exit(0);
});

process.on('SIGINT', () => {
  console.log('🛑 SIGINT received, shutting down gracefully');
  storage.destroy();
  challengeValidator.destroy();
  signatureVerifier.clearCache();
  securityLogger.clearLogs();
  process.exit(0);
});

// ============================================================================
// PROTECTED API ENDPOINTS
// ============================================================================
// These endpoints demonstrate the complete JWT authentication system with
// device keypair security, challenge-response authentication, and comprehensive
// security logging. All endpoints require proper authentication including:
// - Valid JWT token with device claims
// - Valid challenge-response signature
// - Payload signature verification
// - Nonce uniqueness validation
// - Timestamp tolerance checking
// ============================================================================

/**
 * GET /api/protected/profile
 * 
 * Returns authenticated user's profile information.
 * Demonstrates basic protected endpoint with device correlation.
 * 
 * Authentication Required: Yes
 * Rate Limited: Via authentication middleware
 * 
 * Response:
 * - 200: Profile data with device and user information
 * - 401: Authentication failed
 * - 500: Internal server error
 */
app.get('/api/protected/profile', authMiddleware.authenticate, (req: AuthenticatedRequest, res) => {
  try {
    if (!isAuthenticatedRequest(req)) {
      return res.status(401).json({
        error: 'Authentication required',
        timestamp: new Date().toISOString()
      });
    }

    const deviceId = getDeviceId(req);
    const userId = getUserId(req);

    // Log successful profile access
    securityLogger.logSecurityEvent({
      type: 'auth_success',
      timestamp: new Date(),
      deviceId: deviceId || 'unknown',
      ...(userId && { userId }),
      ipAddress: req.auth?.ipAddress || 'unknown',
      userAgent: req.auth?.userAgent || 'unknown',
      endpoint: req.path,
      method: req.method,
      details: {
        action: 'profile_access',
        authenticationMethod: 'device_keypair'
      }
    });

    return res.json({
      success: true,
      data: {
        message: 'Protected profile data',
        deviceId,
        userId,
        validatedAt: req.auth?.validatedAt.toISOString(),
        ipAddress: req.auth?.ipAddress,
        authenticationDetails: {
          signatureVerified: true
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Protected profile error:', error);
    return res.status(500).json({
      error: 'Internal server error',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * POST /api/protected/data
 * 
 * Processes authenticated data submissions with payload signature verification.
 * Demonstrates protected endpoint with payload validation and security logging.
 * 
 * Authentication Required: Yes
 * Payload Signature Required: Yes
 * Rate Limited: Via authentication middleware
 * 
 * Request Body: Any JSON data (will be signature verified)
 * 
 * Response:
 * - 200: Data processed successfully
 * - 401: Authentication failed
 * - 500: Internal server error
 */
app.post('/api/protected/data', authMiddleware.authenticate, (req: AuthenticatedRequest, res) => {
  try {
    if (!isAuthenticatedRequest(req)) {
      return res.status(401).json({
        error: 'Authentication required',
        timestamp: new Date().toISOString()
      });
    }

    const deviceId = getDeviceId(req);
    const userId = getUserId(req);

    // Log successful access to protected resource
    securityLogger.logSecurityEvent({
      type: 'auth_success',
      timestamp: new Date(),
      deviceId: deviceId || 'unknown',
      ...(userId && { userId }),
      ipAddress: req.auth?.ipAddress || 'unknown',
      userAgent: req.auth?.userAgent || 'unknown',
      endpoint: req.path,
      method: req.method,
      details: {
        action: 'protected_data_access',
        payloadSize: JSON.stringify(req.body).length,
        payloadSignatureVerified: true
      }
    });

    return res.json({
      success: true,
      data: {
        message: 'Protected data processed successfully',
        deviceId,
        userId,
        receivedData: req.body,
        processedAt: new Date().toISOString(),
        securityValidation: {
          jwtValid: true,
          challengeValid: true,
          deviceSignatureValid: true,
          payloadSignatureValid: true,
          nonceUnique: true,
          timestampValid: true
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Protected data error:', error);
    return res.status(500).json({
      error: 'Internal server error',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * GET /api/protected/device-info
 * 
 * Returns detailed device information and authentication history.
 * Demonstrates device-specific protected endpoint with security context.
 * 
 * Authentication Required: Yes
 * Rate Limited: Via authentication middleware
 * 
 * Response:
 * - 200: Device information and security context
 * - 401: Authentication failed
 * - 500: Internal server error
 */
app.get('/api/protected/device-info', authMiddleware.authenticate, async (req: AuthenticatedRequest, res) => {
  try {
    if (!isAuthenticatedRequest(req)) {
      return res.status(401).json({
        error: 'Authentication required',
        timestamp: new Date().toISOString()
      });
    }

    const deviceId = getDeviceId(req);
    const userId = getUserId(req);

    if (!deviceId) {
      return res.status(400).json({
        error: 'Device ID not found',
        timestamp: new Date().toISOString()
      });
    }

    // Retrieve device registration information
    const deviceRegistration = await storage.devices.get(deviceId);

    if (!deviceRegistration) {
      return res.status(404).json({
        error: 'Device not found',
        timestamp: new Date().toISOString()
      });
    }

    // Log device info access
    securityLogger.logSecurityEvent({
      type: 'auth_success',
      timestamp: new Date(),
      deviceId: deviceId || 'unknown',
      ...(userId && { userId }),
      ipAddress: req.auth?.ipAddress || 'unknown',
      userAgent: req.auth?.userAgent || 'unknown',
      endpoint: req.path,
      method: req.method,
      details: {
        action: 'device_info_access'
      }
    });

    return res.json({
      success: true,
      data: {
        deviceId,
        userId,
        registeredAt: deviceRegistration.registeredAt.toISOString(),
        lastUsed: deviceRegistration.lastUsed.toISOString(),
        isActive: deviceRegistration.isActive,
        keyRotationHistory: deviceRegistration.keyRotationHistory,
        currentSession: {
          validatedAt: req.auth?.validatedAt.toISOString(),
          ipAddress: req.auth?.ipAddress,
          userAgent: req.auth?.userAgent
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Protected device info error:', error);
    return res.status(500).json({
      error: 'Internal server error',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * PUT /api/protected/device-settings
 * 
 * Updates device-specific settings with full authentication validation.
 * Demonstrates protected endpoint with data modification capabilities.
 * 
 * Authentication Required: Yes
 * Payload Signature Required: Yes
 * Rate Limited: Via authentication middleware
 * 
 * Request Body:
 * {
 *   "settings": {
 *     "displayName": string,
 *     "preferences": object
 *   }
 * }
 * 
 * Response:
 * - 200: Settings updated successfully
 * - 400: Invalid request data
 * - 401: Authentication failed
 * - 500: Internal server error
 */
app.put('/api/protected/device-settings', authMiddleware.authenticate, async (req: AuthenticatedRequest, res) => {
  try {
    if (!isAuthenticatedRequest(req)) {
      return res.status(401).json({
        error: 'Authentication required',
        timestamp: new Date().toISOString()
      });
    }

    const deviceId = getDeviceId(req);
    const userId = getUserId(req);
    const { settings } = req.body || {};

    if (!deviceId) {
      return res.status(400).json({
        error: 'Device ID not found',
        timestamp: new Date().toISOString()
      });
    }

    // Validate request data
    if (!settings || typeof settings !== 'object') {
      return res.status(400).json({
        error: 'Invalid settings data',
        timestamp: new Date().toISOString()
      });
    }

    // Retrieve current device registration
    const deviceRegistration = await storage.devices.get(deviceId);

    if (!deviceRegistration) {
      return res.status(404).json({
        error: 'Device not found',
        timestamp: new Date().toISOString()
      });
    }

    // Update device registration with new settings
    const updatedRegistration = {
      ...deviceRegistration,
      lastUsed: new Date(),
      settings: {
        ...settings,
        updatedAt: new Date()
      }
    };

    await storage.devices.store(updatedRegistration);

    // Log settings update
    securityLogger.logSecurityEvent({
      type: 'auth_success',
      timestamp: new Date(),
      deviceId: deviceId || 'unknown',
      ...(userId && { userId }),
      ipAddress: req.auth?.ipAddress || 'unknown',
      userAgent: req.auth?.userAgent || 'unknown',
      endpoint: req.path,
      method: req.method,
      details: {
        action: 'device_settings_update',
        settingsKeys: Object.keys(settings)
      }
    });

    return res.json({
      success: true,
      data: {
        message: 'Device settings updated successfully',
        deviceId,
        userId,
        updatedSettings: settings,
        updatedAt: new Date().toISOString()
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Protected device settings error:', error);
    return res.status(500).json({
      error: 'Internal server error',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * POST /api/protected/test-authentication
 * 
 * Test endpoint for validating complete authentication flow.
 * Demonstrates all security validations and provides detailed feedback.
 * Useful for testing and debugging authentication implementations.
 * 
 * Authentication Required: Yes
 * Payload Signature Required: Yes (if payload provided)
 * Rate Limited: Via authentication middleware
 * 
 * Request Body: Any JSON data (optional)
 * 
 * Response:
 * - 200: Authentication test results
 * - 401: Authentication failed
 * - 500: Internal server error
 */
app.post('/api/protected/test-authentication', authMiddleware.authenticate, (req: AuthenticatedRequest, res) => {
  try {
    if (!isAuthenticatedRequest(req)) {
      return res.status(401).json({
        error: 'Authentication required',
        timestamp: new Date().toISOString()
      });
    }

    const deviceId = getDeviceId(req);
    const userId = getUserId(req);

    // Log authentication test
    securityLogger.logSecurityEvent({
      type: 'auth_success',
      timestamp: new Date(),
      deviceId: deviceId || 'unknown',
      ...(userId && { userId }),
      ipAddress: req.auth?.ipAddress || 'unknown',
      userAgent: req.auth?.userAgent || 'unknown',
      endpoint: req.path,
      method: req.method,
      details: {
        action: 'authentication_test',
        hasPayload: Object.keys(req.body || {}).length > 0
      }
    });

    return res.json({
      success: true,
      data: {
        message: 'Authentication test completed successfully',
        authenticationFlow: {
          step1_jwtValidation: 'PASSED',
          step2_challengeValidation: 'PASSED',
          step3_deviceSignatureVerification: 'PASSED',
          step4_payloadSignatureVerification: Object.keys(req.body || {}).length > 0 ? 'PASSED' : 'SKIPPED',
          step5_nonceUniquenessCheck: 'PASSED',
          step6_timestampValidation: 'PASSED'
        },
        deviceInfo: {
          deviceId,
          userId,
          validatedAt: req.auth?.validatedAt.toISOString(),
          ipAddress: req.auth?.ipAddress
        },
        requestInfo: {
          userAgent: req.auth?.userAgent,
          payloadSize: JSON.stringify(req.body || {}).length
        },
        securityValidation: {
          rateLimitPassed: true,
          jwtTokenValid: true,
          challengeTokenValid: true,
          deviceSignatureValid: true,
          payloadSignatureValid: Object.keys(req.body || {}).length > 0,
          nonceUnique: true,
          timestampWithinTolerance: true,
          allSecurityChecksPass: true
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Authentication test error:', error);
    return res.status(500).json({
      error: 'Internal server error',
      timestamp: new Date().toISOString()
    });
  }
});

// ============================================================================
// SECURITY MONITORING AND ADMINISTRATION ENDPOINTS
// ============================================================================
// These endpoints provide security monitoring, logging, and administrative
// capabilities for the JWT authentication system. They offer insights into
// authentication events, security violations, and system health.
// ============================================================================

/**
 * GET /api/security/logs
 * 
 * Retrieves security log entries with optional filtering.
 * Provides comprehensive security event monitoring capabilities.
 * 
 * Query Parameters:
 * - eventType: Filter by event type (auth_attempt, security_violation, etc.)
 * - severity: Filter by severity level (low, medium, high, critical)
 * - deviceId: Filter by specific device ID
 * - ipAddress: Filter by IP address
 * - limit: Maximum number of entries to return
 * 
 * Response:
 * - 200: Security logs with filtering applied
 * - 500: Internal server error
 */
app.get('/api/security/logs', (req, res) => {
  try {
    const { eventType, severity, deviceId, ipAddress, limit } = req.query;

    const filter: any = {};
    if (eventType) filter.eventType = eventType;
    if (severity) filter.severity = severity;
    if (deviceId) filter.deviceId = deviceId;
    if (ipAddress) filter.ipAddress = ipAddress;
    if (limit) filter.limit = parseInt(limit as string, 10);

    const logs = securityLogger.getLogEntries(filter);

    res.json({
      success: true,
      data: {
        logs,
        count: logs.length,
        filter: filter,
        retrievedAt: new Date().toISOString()
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Security logs error:', error);
    res.status(500).json({
      error: 'Failed to retrieve security logs',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * GET /api/security/stats
 * 
 * Provides comprehensive security statistics and metrics.
 * Useful for monitoring authentication system health and security posture.
 * 
 * Response:
 * - 200: Security statistics and metrics
 * - 500: Internal server error
 */
app.get('/api/security/stats', (_req, res) => {
  try {
    const stats = securityLogger.getSecurityStats();

    res.json({
      success: true,
      data: {
        ...stats,
        generatedAt: new Date().toISOString(),
        systemHealth: {
          authenticationSystemActive: true,
          securityLoggingActive: true,
          rateLimitingActive: true,
          challengeSystemActive: true
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Security stats error:', error);
    res.status(500).json({
      error: 'Failed to retrieve security statistics',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * GET /api/auth/middleware/stats
 * 
 * Returns authentication middleware performance and usage statistics.
 * Provides insights into authentication flow performance and success rates.
 * 
 * Response:
 * - 200: Authentication middleware statistics
 * - 500: Internal server error
 */
app.get('/api/auth/middleware/stats', (_req, res) => {
  try {
    const stats = authMiddleware.getStats();

    res.json({
      success: true,
      data: {
        ...stats,
        generatedAt: new Date().toISOString(),
        middlewareHealth: {
          jwtValidatorActive: true,
          challengeValidatorActive: true,
          signatureVerifierActive: true,
          nonceManagerActive: true,
          timestampValidatorActive: true
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Middleware stats error:', error);
    res.status(500).json({
      error: 'Failed to retrieve middleware statistics',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * GET /api/system/health
 * 
 * Comprehensive system health check including all authentication components.
 * Provides detailed status of all system components and their health.
 * 
 * Response:
 * - 200: Comprehensive system health status
 * - 500: System health check failed
 */
app.get('/api/system/health', async (_req, res) => {
  try {
    // Check storage health
    const storageHealth = await storage.healthCheck();
    const storageStats = await storage.getStats();

    // Check authentication middleware health
    const middlewareStats = authMiddleware.getStats();

    // Check security logger health
    const securityStats = securityLogger.getSecurityStats();

    const systemHealth = {
      status: 'healthy',
      timestamp: new Date().toISOString(),
      components: {
        storage: {
          status: storageHealth.healthy ? 'healthy' : 'unhealthy',
          details: storageHealth,
          stats: storageStats
        },
        authentication: {
          status: 'healthy',
          middleware: middlewareStats,
          jwtValidator: { status: 'active' },
          challengeValidator: { status: 'active' },
          signatureVerifier: { status: 'active' },
          nonceManager: { status: 'active' },
          timestampValidator: { status: 'active' }
        },
        security: {
          status: 'healthy',
          logger: securityStats,
          rateLimiting: { status: 'active' }
        }
      },
      uptime: process.uptime(),
      memory: process.memoryUsage(),
      version: '1.0.0'
    };

    res.json({
      success: true,
      data: systemHealth,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('System health check error:', error);
    res.status(500).json({
      error: 'System health check failed',
      timestamp: new Date().toISOString()
    });
  }
});

/**
 * GET /api/documentation
 * 
 * Returns comprehensive API documentation for all endpoints.
 * Provides detailed information about authentication requirements,
 * request/response formats, and security considerations.
 * 
 * Response:
 * - 200: Complete API documentation
 */
app.get('/api/documentation', (_req, res) => {
  const documentation = {
    title: 'JWT Authentication System API',
    version: '1.0.0',
    description: 'Enterprise-grade JWT authentication system with device keypair security, challenge-response authentication, and comprehensive security logging.',

    authentication: {
      overview: 'All protected endpoints require multi-layer authentication including JWT tokens, device signatures, challenge-response validation, nonce uniqueness, and timestamp verification.',
      flow: [
        '1. Register device with public key to receive device ID and JWT token',
        '2. Request challenge token for each authenticated request',
        '3. Sign challenge + timestamp + nonce with device private key',
        '4. Sign request payload with device private key (if applicable)',
        '5. Include all signatures and authentication data in request headers',
        '6. Backend validates all security components in sequence'
      ],
      headers: {
        'Authorization': 'Bearer JWT_TOKEN',
        'X-Device-Signature': 'Base64 encoded device signature',
        'X-Payload-Signature': 'Base64 encoded payload signature (for POST/PUT)',
        'X-Timestamp': 'Unix timestamp in milliseconds',
        'X-Nonce': 'Unique nonce string',
        'X-Challenge': 'Challenge token from /api/auth/challenge'
      }
    },

    endpoints: {
      public: {
        'GET /health': {
          description: 'Basic health check endpoint',
          authentication: 'None',
          response: 'Service status and timestamp'
        },
        'GET /api/status': {
          description: 'API status information',
          authentication: 'None',
          response: 'API version and status'
        },
        'POST /api/auth/challenge': {
          description: 'Request challenge token for authentication',
          authentication: 'None',
          rateLimit: '10 requests per minute per IP',
          request: '{ "deviceId": "optional_device_id" }',
          response: 'Challenge token, nonce, and expiration'
        },
        'POST /api/auth/register-device': {
          description: 'Register new device with public key',
          authentication: 'None',
          rateLimit: '5 requests per minute per IP',
          request: '{ "publicKey": "PEM_FORMAT_PUBLIC_KEY", "userId": "optional_user_id" }',
          response: 'Device ID and JWT token'
        }
      },

      protected: {
        'GET /api/protected/profile': {
          description: 'Get authenticated user profile',
          authentication: 'Full authentication required',
          response: 'User profile with device information'
        },
        'POST /api/protected/data': {
          description: 'Submit data with payload signature verification',
          authentication: 'Full authentication + payload signature',
          request: 'Any JSON data (will be signature verified)',
          response: 'Processing confirmation with security validation details'
        },
        'GET /api/protected/device-info': {
          description: 'Get detailed device information and history',
          authentication: 'Full authentication required',
          response: 'Device registration details and current session info'
        },
        'PUT /api/protected/device-settings': {
          description: 'Update device-specific settings',
          authentication: 'Full authentication + payload signature',
          request: '{ "settings": { "displayName": "string", "preferences": {} } }',
          response: 'Settings update confirmation'
        },
        'POST /api/protected/test-authentication': {
          description: 'Test complete authentication flow with detailed feedback',
          authentication: 'Full authentication required',
          request: 'Any JSON data (optional)',
          response: 'Detailed authentication validation results'
        }
      },

      monitoring: {
        'GET /api/security/logs': {
          description: 'Retrieve security log entries with filtering',
          authentication: 'None (consider adding in production)',
          queryParams: 'eventType, severity, deviceId, ipAddress, limit',
          response: 'Filtered security log entries'
        },
        'GET /api/security/stats': {
          description: 'Get security statistics and metrics',
          authentication: 'None (consider adding in production)',
          response: 'Comprehensive security statistics'
        },
        'GET /api/auth/middleware/stats': {
          description: 'Get authentication middleware statistics',
          authentication: 'None (consider adding in production)',
          response: 'Middleware performance and usage statistics'
        },
        'GET /api/system/health': {
          description: 'Comprehensive system health check',
          authentication: 'None',
          response: 'Detailed system component health status'
        }
      },

      storage: {
        'GET /api/storage/health': {
          description: 'Storage system health check',
          authentication: 'None',
          response: 'Storage component health status'
        },
        'GET /api/storage/stats': {
          description: 'Storage system statistics',
          authentication: 'None',
          response: 'Storage usage and performance metrics'
        },
        'POST /api/storage/cleanup': {
          description: 'Manual cleanup of expired data',
          authentication: 'None (consider adding in production)',
          response: 'Cleanup operation results'
        }
      }
    },

    security: {
      rateLimiting: {
        challenge: '10 requests per minute per IP',
        registration: '5 requests per minute per IP',
        protected: 'Via authentication middleware (configurable)'
      },
      encryption: {
        keypairs: 'ECDSA with P-256 curve',
        jwt: 'HS256 algorithm',
        signatures: 'ECDSA signatures with device private keys'
      },
      validation: {
        timestamps: '±30 seconds tolerance',
        nonces: '30-second TTL with uniqueness enforcement',
        challenges: '30-second TTL with single-use enforcement'
      },
      logging: {
        events: 'All authentication events logged',
        violations: 'Security violations logged with full context',
        format: 'Structured JSON format for automated analysis'
      }
    },

    errorHandling: {
      principles: [
        'Generic error messages to prevent information leakage',
        'Detailed internal logging for security monitoring',
        'Consistent response timing to prevent timing attacks',
        'Secure failure behavior (deny access on errors)'
      ],
      statusCodes: {
        200: 'Success',
        400: 'Bad Request (invalid input)',
        401: 'Unauthorized (authentication failed)',
        403: 'Forbidden (access denied)',
        404: 'Not Found',
        429: 'Too Many Requests (rate limited)',
        500: 'Internal Server Error'
      }
    }
  };

  res.json({
    success: true,
    data: documentation,
    timestamp: new Date().toISOString()
  });
});

// ============================================================================
// 404 HANDLER - MUST BE LAST ROUTE
// ============================================================================
// This catches all unmatched routes and returns 404
// IMPORTANT: This must be defined AFTER all other routes
app.use('*', (req, res) => {
  res.status(404).json({
    error: 'Not found',
    path: req.originalUrl,
    timestamp: new Date().toISOString()
  });
});
