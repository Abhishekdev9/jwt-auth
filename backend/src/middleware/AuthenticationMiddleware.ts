/**
 * Authentication Middleware
 * 
 * Orchestrates all security validators in the proper order:
 * 1. Rate Limiting
 * 2. JWT Token Validation
 * 3. Challenge Validation
 * 4. Signature Verification
 * 5. Nonce Validation
 * 6. Timestamp Validation
 */

import { Request, Response, NextFunction } from 'express';
import { JWTValidator } from '../validators/JWTValidator.js';
import { ChallengeValidator } from '../validators/ChallengeValidator.js';
import { WebCryptoSignatureVerifier, DeviceSignatureData } from '../validators/SignatureVerifier.js';
import { NonceManager } from '../validators/NonceManager.js';
import { TimestampValidator } from '../validators/TimestampValidator.js';
import { JWTPayload } from '../utils/jwt.js';

// Extended Request interface with authentication context
export interface AuthenticatedRequest extends Request {
  auth?: {
    deviceId: string;
    userId?: string | undefined;
    jwtPayload: JWTPayload;
    validatedAt: Date;
    ipAddress: string;
    userAgent: string;
  };
}

// Authentication result for internal processing
interface AuthenticationResult {
  success: boolean;
  deviceId?: string;
  userId?: string;
  jwtPayload?: JWTPayload;
  error?: string;
  errorType?: 'jwt' | 'challenge' | 'signature' | 'nonce' | 'timestamp' | 'rate_limit' | 'internal';
  details?: any;
}

// Security event types for logging
interface SecurityEvent {
  type: 'auth_success' | 'auth_failure' | 'security_violation' | 'rate_limit_exceeded';
  timestamp: Date;
  deviceId?: string | undefined;
  userId?: string | undefined;
  ipAddress: string;
  userAgent: string;
  endpoint: string;
  method: string;
  error?: string | undefined;
  errorType?: string | undefined;
  details?: any;
}

// Configuration interface
export interface AuthMiddlewareConfig {
  jwtValidator: JWTValidator;
  challengeValidator: ChallengeValidator;
  signatureVerifier: WebCryptoSignatureVerifier;
  nonceManager: NonceManager;
  timestampValidator: TimestampValidator;
  securityLogger?: (event: SecurityEvent) => void;
  rateLimiter?: (req: Request) => Promise<{ allowed: boolean; retryAfter?: number }>;
  skipRateLimit?: boolean;
  genericErrorMessage?: string;
  responseDelayMs?: number;
}

/**
 * Authentication Middleware Class
 */
export class AuthenticationMiddleware {
  private readonly config: Required<AuthMiddlewareConfig>;

  constructor(config: AuthMiddlewareConfig) {
    this.config = {
      ...config,
      securityLogger: config.securityLogger || this.defaultSecurityLogger,
      rateLimiter: config.rateLimiter || this.defaultRateLimiter,
      skipRateLimit: config.skipRateLimit || false,
      genericErrorMessage: config.genericErrorMessage || 'Authentication failed',
      responseDelayMs: config.responseDelayMs || 100
    };
  }

  /**
   * Main authentication middleware function
   */
  authenticate = async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      const ipAddress = this.extractIPAddress(req);
      const userAgent = req.get('User-Agent') || 'unknown';
      const endpoint = req.path;
      const method = req.method;

      // Step 1: Rate Limiting
      if (!this.config.skipRateLimit) {
        const rateLimitResult = await this.config.rateLimiter(req);
        if (!rateLimitResult.allowed) {
          await this.handleRateLimitExceeded(req, res, rateLimitResult.retryAfter);
          return;
        }
      }

      // Step 2: Extract and validate headers
      const authHeaders = this.extractAuthHeaders(req);
      if (!authHeaders.isValid) {
        await this.handleAuthenticationFailure(
          req, res,
          { success: false, error: authHeaders.error || 'Invalid headers', errorType: 'jwt' },
          ipAddress, userAgent, endpoint, method
        );
        return;
      }

      // Step 3: JWT Validation
      const jwtResult = await this.validateJWT(authHeaders.jwt!);
      if (!jwtResult.success) {
        await this.handleAuthenticationFailure(req, res, jwtResult, ipAddress, userAgent, endpoint, method);
        return;
      }

      // Step 4: Challenge Validation
      const challengeResult = await this.validateChallenge(authHeaders.challenge!);
      if (!challengeResult.success) {
        await this.handleAuthenticationFailure(req, res, challengeResult, ipAddress, userAgent, endpoint, method);
        return;
      }

      // Step 5: Signature Verification
      const signatureResult = await this.validateSignatures(authHeaders, jwtResult.deviceId!, req.body);
      if (!signatureResult.success) {
        await this.handleAuthenticationFailure(req, res, signatureResult, ipAddress, userAgent, endpoint, method);
        return;
      }

      // Step 6: Nonce Validation
      const nonceResult = await this.validateNonce(authHeaders.nonce!, jwtResult.deviceId!, ipAddress, userAgent);
      if (!nonceResult.success) {
        await this.handleAuthenticationFailure(req, res, nonceResult, ipAddress, userAgent, endpoint, method);
        return;
      }

      // Step 7: Timestamp Validation
      const timestampResult = await this.validateTimestamp(authHeaders.timestamp!, jwtResult.deviceId!, ipAddress, userAgent);
      if (!timestampResult.success) {
        await this.handleAuthenticationFailure(req, res, timestampResult, ipAddress, userAgent, endpoint, method);
        return;
      }

      // All validations passed - set up authenticated request context
      req.auth = {
        deviceId: jwtResult.deviceId!,
        userId: jwtResult.userId || undefined,
        jwtPayload: jwtResult.jwtPayload!,
        validatedAt: new Date(),
        ipAddress,
        userAgent
      };

      // Log successful authentication
      await this.logSecurityEvent({
        type: 'auth_success',
        timestamp: new Date(),
        deviceId: jwtResult.deviceId || undefined,
        userId: jwtResult.userId || undefined,
        ipAddress,
        userAgent,
        endpoint,
        method
      });

      next();
    } catch (error) {
      console.error('Authentication middleware error:', error);
      await this.handleInternalError(req, res, error);
    }
  };

  /**
   * Extract authentication headers from request
   */
  private extractAuthHeaders(req: Request): {
    isValid: boolean;
    error?: string;
    jwt?: string;
    deviceSignature?: string;
    payloadSignature?: string;
    challenge?: string;
    timestamp?: number;
    nonce?: string;
  } {
    // Extract JWT from Authorization header
    const authHeader = req.get('Authorization');
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return { isValid: false, error: 'Missing or invalid Authorization header' };
    }
    const jwt = authHeader.substring(7); // Remove 'Bearer ' prefix

    // Extract custom authentication headers
    const deviceSignature = req.get('X-Device-Signature');
    const payloadSignature = req.get('X-Payload-Signature');
    const challenge = req.get('X-Challenge');
    const timestampHeader = req.get('X-Timestamp');
    const nonce = req.get('X-Nonce');

    // Validate required headers are present
    if (!deviceSignature) {
      return { isValid: false, error: 'Missing X-Device-Signature header' };
    }
    if (!payloadSignature) {
      return { isValid: false, error: 'Missing X-Payload-Signature header' };
    }
    if (!challenge) {
      return { isValid: false, error: 'Missing X-Challenge header' };
    }
    if (!timestampHeader) {
      return { isValid: false, error: 'Missing X-Timestamp header' };
    }
    if (!nonce) {
      return { isValid: false, error: 'Missing X-Nonce header' };
    }

    // Parse timestamp
    const timestamp = parseInt(timestampHeader, 10);
    if (isNaN(timestamp)) {
      return { isValid: false, error: 'Invalid X-Timestamp header format' };
    }

    return {
      isValid: true,
      jwt,
      deviceSignature,
      payloadSignature,
      challenge,
      timestamp,
      nonce
    };
  }

  /**
   * Validate JWT token and extract device information
   */
  private async validateJWT(jwt: string): Promise<AuthenticationResult> {
    try {
      const validationResult = this.config.jwtValidator.validateTokenSync(jwt);

      if (!validationResult.isValid) {
        return {
          success: false,
          error: validationResult.error || 'JWT validation failed',
          errorType: 'jwt'
        };
      }

      const deviceId = this.config.jwtValidator.extractDeviceId(validationResult.payload!);

      return {
        success: true,
        deviceId,
        userId: validationResult.payload!.sub,
        jwtPayload: validationResult.payload!
      };
    } catch (error) {
      return {
        success: false,
        error: 'JWT validation error',
        errorType: 'jwt',
        details: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Validate challenge token
   */
  private async validateChallenge(challenge: string): Promise<AuthenticationResult> {
    try {
      // Validate and consume the challenge (single-use enforcement)
      await this.config.challengeValidator.validateAndConsumeChallenge(challenge);

      return { success: true };
    } catch (error) {
      return {
        success: false,
        error: 'Challenge validation failed',
        errorType: 'challenge',
        details: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Validate device and payload signatures
   */
  private async validateSignatures(
    authHeaders: any,
    deviceId: string,
    payload: any
  ): Promise<AuthenticationResult> {
    try {
      const deviceSignatureData: DeviceSignatureData = {
        challenge: authHeaders.challenge!,
        timestamp: authHeaders.timestamp!,
        nonce: authHeaders.nonce!
      };

      // Normalize payload - treat empty objects as null for GET requests
      const normalizedPayload = (payload && Object.keys(payload).length === 0) ? null : payload;

      const verificationResult = await this.config.signatureVerifier.verifyRequestSignatures(
        authHeaders.deviceSignature!,
        authHeaders.payloadSignature!,
        deviceSignatureData,
        normalizedPayload,
        deviceId
      );

      if (!verificationResult.isValid) {
        return {
          success: false,
          error: verificationResult.error || 'Signature verification failed',
          errorType: 'signature'
        };
      }

      return { success: true };
    } catch (error) {
      return {
        success: false,
        error: 'Signature verification error',
        errorType: 'signature',
        details: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Validate nonce for replay attack prevention
   */
  private async validateNonce(
    nonce: string,
    deviceId: string,
    ipAddress: string,
    userAgent: string
  ): Promise<AuthenticationResult> {
    try {
      const validationResult = await this.config.nonceManager.validateNonceComprehensive(
        nonce, deviceId, ipAddress, userAgent
      );

      if (!validationResult.isValid) {
        return {
          success: false,
          error: validationResult.reason || 'Nonce validation failed',
          errorType: 'nonce',
          details: { isReplayAttack: validationResult.isReplayAttack }
        };
      }

      return { success: true };
    } catch (error) {
      return {
        success: false,
        error: 'Nonce validation error',
        errorType: 'nonce',
        details: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Validate request timestamp
   */
  private async validateTimestamp(
    timestamp: number,
    deviceId: string,
    ipAddress: string,
    userAgent: string
  ): Promise<AuthenticationResult> {
    try {
      const validationResult = this.config.timestampValidator.validateTimestampComprehensive(
        timestamp, deviceId, ipAddress, userAgent
      );

      if (!validationResult.isValid) {
        return {
          success: false,
          error: validationResult.reason || 'Timestamp validation failed',
          errorType: 'timestamp',
          details: {
            isViolation: validationResult.isViolation,
            timeDifference: validationResult.timeDifference
          }
        };
      }

      return { success: true };
    } catch (error) {
      return {
        success: false,
        error: 'Timestamp validation error',
        errorType: 'timestamp',
        details: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Handle rate limit exceeded with proper logging and response
   */
  private async handleRateLimitExceeded(
    req: Request,
    res: Response,
    retryAfter?: number
  ): Promise<void> {
    const ipAddress = this.extractIPAddress(req);
    const userAgent = req.get('User-Agent') || 'unknown';

    await this.logSecurityEvent({
      type: 'rate_limit_exceeded',
      timestamp: new Date(),
      deviceId: undefined,
      userId: undefined,
      ipAddress,
      userAgent,
      endpoint: req.path,
      method: req.method,
      details: { retryAfter }
    });

    // Set retry-after header if provided
    if (retryAfter) {
      res.set('Retry-After', retryAfter.toString());
    }

    // Add consistent delay before responding
    await this.addResponseDelay();

    res.status(429).json({
      error: 'Too many requests',
      timestamp: new Date().toISOString()
    });
  }

  /**
   * Handle authentication failure with secure error responses
   */
  private async handleAuthenticationFailure(
    _req: Request,
    res: Response,
    result: AuthenticationResult,
    ipAddress: string,
    userAgent: string,
    endpoint: string,
    method: string
  ): Promise<void> {
    await this.logSecurityEvent({
      type: result.errorType === 'nonce' && result.details?.isReplayAttack ? 'security_violation' : 'auth_failure',
      timestamp: new Date(),
      deviceId: result.deviceId || undefined,
      userId: result.userId || undefined,
      ipAddress,
      userAgent,
      endpoint,
      method,
      error: result.error,
      errorType: result.errorType,
      details: result.details
    });

    await this.addResponseDelay();

    res.status(401).json({
      error: this.config.genericErrorMessage,
      timestamp: new Date().toISOString()
    });
  }

  /**
   * Handle internal errors securely
   */
  private async handleInternalError(req: Request, res: Response, error: any): Promise<void> {
    const ipAddress = this.extractIPAddress(req);
    const userAgent = req.get('User-Agent') || 'unknown';

    await this.logSecurityEvent({
      type: 'auth_failure',
      timestamp: new Date(),
      deviceId: undefined,
      userId: undefined,
      ipAddress,
      userAgent,
      endpoint: req.path,
      method: req.method,
      error: 'Internal authentication error',
      errorType: 'internal',
      details: error instanceof Error ? error.message : 'Unknown error'
    });

    await this.addResponseDelay();

    res.status(500).json({
      error: 'Authentication service unavailable',
      timestamp: new Date().toISOString()
    });
  }

  /**
   * Extract client IP address
   */
  private extractIPAddress(req: Request): string {
    return req.ip || req.socket.remoteAddress || 'unknown';
  }

  /**
   * Add consistent response delay to prevent timing attacks
   */
  private async addResponseDelay(): Promise<void> {
    if (this.config.responseDelayMs > 0) {
      await new Promise(resolve => setTimeout(resolve, this.config.responseDelayMs));
    }
  }

  /**
   * Log security events
   */
  private async logSecurityEvent(event: SecurityEvent): Promise<void> {
    try {
      this.config.securityLogger(event);
    } catch (error) {
      console.error('Security logging error:', error);
    }
  }

  /**
   * Default security logger
   */
  private defaultSecurityLogger = (event: SecurityEvent): void => {
    console.log(`[SECURITY] ${event.type.toUpperCase()}:`, {
      timestamp: event.timestamp.toISOString(),
      deviceId: event.deviceId,
      userId: event.userId,
      ipAddress: event.ipAddress,
      endpoint: event.endpoint,
      method: event.method,
      error: event.error,
      errorType: event.errorType,
      details: event.details
    });
  };

  /**
   * Default rate limiter (no-op)
   */
  private defaultRateLimiter = async (_req: Request): Promise<{ allowed: boolean; retryAfter?: number }> => {
    return { allowed: true };
  };

  /**
   * Create middleware factory function
   */
  static create(config: AuthMiddlewareConfig) {
    const middleware = new AuthenticationMiddleware(config);
    return middleware.authenticate;
  }

  /**
   * Get middleware statistics
   */
  getStats() {
    return {
      config: {
        skipRateLimit: this.config.skipRateLimit,
        genericErrorMessage: this.config.genericErrorMessage,
        responseDelayMs: this.config.responseDelayMs
      },
      timestamp: new Date().toISOString()
    };
  }
}

/**
 * Utility function to create authentication middleware with default configuration
 */
export function createAuthenticationMiddleware(config: AuthMiddlewareConfig) {
  return AuthenticationMiddleware.create(config);
}

/**
 * Type guard to check if request is authenticated
 */
export function isAuthenticatedRequest(req: Request): req is AuthenticatedRequest {
  return 'auth' in req && req.auth !== undefined;
}

/**
 * Utility function to extract device ID from authenticated request
 */
export function getDeviceId(req: Request): string | undefined {
  if (isAuthenticatedRequest(req) && req.auth) {
    return req.auth.deviceId;
  }
  return undefined;
}

/**
 * Utility function to extract user ID from authenticated request
 */
export function getUserId(req: Request): string | undefined {
  if (isAuthenticatedRequest(req) && req.auth) {
    return req.auth.userId;
  }
  return undefined;
}