/**
 * JWT Utility Functions
 * 
 * Handles JWT token generation and validation for the authentication system.
 * Implements secure token issuance with device claims for correlation with keypairs.
 * 
 * Requirements: 5.1, 5.4
 */

import jwt from 'jsonwebtoken';
import crypto from 'crypto';

export interface JWTPayload {
  sub: string; // User ID (optional for device registration)
  deviceId: string;
  iat: number;
  exp: number;
  iss: string;
}

export interface TokenGenerationOptions {
  deviceId: string;
  userId?: string;
  expiresIn?: string; // Default: '1h'
}

/**
 * JWT configuration and constants
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-key-change-in-production';
const JWT_ISSUER = process.env.JWT_ISSUER || 'jwt-auth-system';
const DEFAULT_EXPIRES_IN = '1h';

/**
 * Generates a JWT token with device claims
 * Requirements: 5.1, 5.4
 */
export function generateJWTToken(options: TokenGenerationOptions): string {
  const { deviceId, userId, expiresIn = DEFAULT_EXPIRES_IN } = options;

  const payload = {
    sub: userId || 'anonymous', // Use anonymous for device-only registration
    deviceId,
    iss: JWT_ISSUER
  };

  const signOptions: any = {
    expiresIn,
    algorithm: 'HS256'
  };

  const token = jwt.sign(payload, JWT_SECRET, signOptions);

  return token;
}

/**
 * Validates and decodes a JWT token
 * Requirements: 5.2, 5.3
 */
export function validateJWTToken(token: string): JWTPayload {
  try {
    const verifyOptions: jwt.VerifyOptions = {
      issuer: JWT_ISSUER,
      algorithms: ['HS256']
    };

    const decoded = jwt.verify(token, JWT_SECRET, verifyOptions) as JWTPayload;

    return decoded;
  } catch (error) {
    if (error instanceof jwt.TokenExpiredError) {
      throw new Error('Token expired');
    } else if (error instanceof jwt.JsonWebTokenError) {
      throw new Error('Invalid token');
    } else {
      throw new Error('Token validation failed');
    }
  }
}

/**
 * Extracts device ID from JWT payload
 * Requirements: 5.4
 */
export function extractDeviceId(payload: JWTPayload): string {
  if (!payload.deviceId || typeof payload.deviceId !== 'string') {
    throw new Error('Invalid device ID in token');
  }
  return payload.deviceId;
}

/**
 * Checks if a JWT token is expired
 * Requirements: 5.3
 */
export function isTokenExpired(payload: JWTPayload): boolean {
  const currentTime = Math.floor(Date.now() / 1000);
  return payload.exp < currentTime;
}

/**
 * Generates a cryptographically secure device ID
 * Requirements: 1.2
 */
export function generateDeviceId(): string {
  // Generate 32 random bytes and convert to hex string
  const randomBytes = new Uint8Array(32);
  crypto.webcrypto.getRandomValues(randomBytes);
  return Array.from(randomBytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Validates device ID format
 */
export function isValidDeviceId(deviceId: string): boolean {
  // Device ID should be 64-character hex string
  const hexPattern = /^[a-f0-9]{64}$/;
  return hexPattern.test(deviceId);
}

/**
 * Validates public key PEM format
 */
export function isValidPublicKeyPEM(publicKey: string): boolean {
  const pemPattern = /^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/\s]+={0,2})\s*-----END PUBLIC KEY-----$/;
  return pemPattern.test(publicKey.trim());
}

/**
 * Creates a JWT token response object
 */
export interface JWTTokenResponse {
  token: string;
  expiresAt: Date;
  deviceId: string;
  tokenType: 'Bearer';
}

export function createTokenResponse(token: string, deviceId: string): JWTTokenResponse {
  // Decode to get expiration time
  const decoded = jwt.decode(token) as JWTPayload;
  const expiresAt = new Date(decoded.exp * 1000);

  return {
    token,
    expiresAt,
    deviceId,
    tokenType: 'Bearer'
  };
}

/**
 * Utility functions for testing and development
 */
export const JWTUtils = {
  /**
   * Creates a mock JWT payload for testing
   */
  createMockPayload(overrides: Partial<JWTPayload> = {}): JWTPayload {
    const now = Math.floor(Date.now() / 1000);
    return {
      sub: 'test-user',
      deviceId: generateDeviceId(),
      iat: now,
      exp: now + 3600, // 1 hour
      iss: JWT_ISSUER,
      ...overrides
    };
  },

  /**
   * Validates JWT payload structure
   */
  isValidPayload(payload: any): payload is JWTPayload {
    return (
      payload &&
      typeof payload === 'object' &&
      typeof payload.sub === 'string' &&
      typeof payload.deviceId === 'string' &&
      typeof payload.iat === 'number' &&
      typeof payload.exp === 'number' &&
      typeof payload.iss === 'string'
    );
  }
};