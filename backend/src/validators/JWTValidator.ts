/**
 * JWT Validator
 * 
 * Validates JWT tokens and extracts device identification for the authentication system.
 * Implements comprehensive JWT validation including expiration checking and device ID correlation.
 * 
 * Requirements: 5.1, 5.2, 5.3, 5.4, 5.5
 */

import { validateJWTToken, extractDeviceId, isTokenExpired, JWTPayload } from '../utils/jwt.js';

export interface JWTValidationResult {
  isValid: boolean;
  payload?: JWTPayload;
  error?: string;
}

export interface JWTValidatorInterface {
  validateToken(token: string): Promise<JWTPayload>;
  extractDeviceId(payload: JWTPayload): string;
  isTokenExpired(payload: JWTPayload): boolean;
  validateTokenSync(token: string): JWTValidationResult;
}

/**
 * JWT Validator class for comprehensive JWT token validation
 * 
 * This class provides JWT token validation, expiration checking, and device ID extraction
 * as required by the authentication system. It serves as the primary interface for JWT
 * operations in the authentication middleware.
 * 
 * Requirements: 5.1, 5.2, 5.3, 5.4, 5.5
 */
export class JWTValidator implements JWTValidatorInterface {
  /**
   * Validates a JWT token and returns the payload
   * 
   * This method performs comprehensive JWT validation including:
   * - Signature verification
   * - Issuer validation
   * - Algorithm validation (HS256)
   * - Expiration checking
   * - Payload structure validation
   * 
   * Requirements: 5.2, 5.3, 5.5
   * 
   * @param token - The JWT token to validate
   * @returns Promise resolving to the validated JWT payload
   * @throws Error if token is invalid, expired, or malformed
   */
  async validateToken(token: string): Promise<JWTPayload> {
    if (!token || typeof token !== 'string') {
      throw new Error('Invalid token format');
    }

    // Remove Bearer prefix if present
    const cleanToken = token.replace(/^Bearer\s+/, '');

    try {
      // Validate and decode the token using JWT utilities
      const payload = validateJWTToken(cleanToken);

      // Additional validation for required fields
      if (!payload.deviceId || typeof payload.deviceId !== 'string') {
        throw new Error('Token missing required device ID');
      }

      if (!payload.sub || typeof payload.sub !== 'string') {
        throw new Error('Token missing required subject');
      }

      if (!payload.iss || typeof payload.iss !== 'string') {
        throw new Error('Token missing required issuer');
      }

      // Verify token is not expired (double-check)
      if (this.isTokenExpired(payload)) {
        throw new Error('Token expired');
      }

      return payload;
    } catch (error) {
      // Re-throw with consistent error handling
      if (error instanceof Error) {
        throw error;
      }
      throw new Error('Token validation failed');
    }
  }

  /**
   * Extracts device ID from JWT payload
   * 
   * This method safely extracts the device ID from a validated JWT payload
   * for correlation with device keypairs in the authentication system.
   * 
   * Requirements: 5.4
   * 
   * @param payload - The validated JWT payload
   * @returns The device ID string
   * @throws Error if device ID is missing or invalid
   */
  extractDeviceId(payload: JWTPayload): string {
    return extractDeviceId(payload);
  }

  /**
   * Checks if a JWT token is expired
   * 
   * This method checks the expiration time (exp claim) against the current
   * server time to determine if the token is still valid.
   * 
   * Requirements: 5.3
   * 
   * @param payload - The JWT payload to check
   * @returns True if the token is expired, false otherwise
   */
  isTokenExpired(payload: JWTPayload): boolean {
    return isTokenExpired(payload);
  }

  /**
   * Synchronous token validation with detailed result
   * 
   * This method provides synchronous JWT validation with a detailed result
   * object that includes validation status, payload, and error information.
   * Useful for middleware that needs to handle validation results without
   * throwing exceptions.
   * 
   * Requirements: 5.2, 5.3, 5.5
   * 
   * @param token - The JWT token to validate
   * @returns Validation result with status, payload, and error details
   */
  validateTokenSync(token: string): JWTValidationResult {
    try {
      if (!token || typeof token !== 'string') {
        return {
          isValid: false,
          error: 'Invalid token format'
        };
      }

      // Remove Bearer prefix if present
      const cleanToken = token.replace(/^Bearer\s+/, '');

      // Validate and decode the token
      const payload = validateJWTToken(cleanToken);

      // Additional validation for required fields
      if (!payload.deviceId || typeof payload.deviceId !== 'string') {
        return {
          isValid: false,
          error: 'Token missing required device ID'
        };
      }

      if (!payload.sub || typeof payload.sub !== 'string') {
        return {
          isValid: false,
          error: 'Token missing required subject'
        };
      }

      if (!payload.iss || typeof payload.iss !== 'string') {
        return {
          isValid: false,
          error: 'Token missing required issuer'
        };
      }

      // Check expiration
      if (this.isTokenExpired(payload)) {
        return {
          isValid: false,
          error: 'Token expired'
        };
      }

      return {
        isValid: true,
        payload
      };
    } catch (error) {
      return {
        isValid: false,
        error: error instanceof Error ? error.message : 'Token validation failed'
      };
    }
  }

  /**
   * Validates token format without full verification
   * 
   * This method performs basic format validation on a JWT token
   * without cryptographic verification. Useful for quick format checks.
   * 
   * @param token - The token to check
   * @returns True if the token has valid JWT format
   */
  isValidTokenFormat(token: string): boolean {
    if (!token || typeof token !== 'string') {
      return false;
    }

    // Remove Bearer prefix if present
    const cleanToken = token.replace(/^Bearer\s+/, '');

    // JWT should have 3 parts separated by dots
    const parts = cleanToken.split('.');
    if (parts.length !== 3) {
      return false;
    }

    // Each part should be base64url encoded
    try {
      for (const part of parts) {
        if (!part || part.length === 0) {
          return false;
        }
        // Basic base64url character check
        if (!/^[A-Za-z0-9_-]+$/.test(part)) {
          return false;
        }
      }
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Extracts payload from token without validation
   * 
   * This method extracts the payload from a JWT token without performing
   * cryptographic validation. Should only be used for non-security purposes
   * like logging or debugging.
   * 
   * @param token - The JWT token
   * @returns The decoded payload or null if invalid format
   */
  extractPayloadUnsafe(token: string): JWTPayload | null {
    try {
      if (!this.isValidTokenFormat(token)) {
        return null;
      }

      const cleanToken = token.replace(/^Bearer\s+/, '');
      const parts = cleanToken.split('.');

      if (parts.length !== 3) {
        return null;
      }

      const payloadPart = parts[1];
      if (!payloadPart) {
        return null;
      }

      // Decode base64url
      const decoded = Buffer.from(payloadPart, 'base64url').toString('utf8');
      const payload = JSON.parse(decoded);

      // Basic structure check
      if (payload && typeof payload === 'object' && payload.deviceId && payload.sub) {
        return payload as JWTPayload;
      }

      return null;
    } catch {
      return null;
    }
  }
}

/**
 * Default JWT validator instance
 * 
 * Provides a singleton instance of the JWT validator for use throughout
 * the application. This ensures consistent JWT validation behavior.
 */
export const jwtValidator = new JWTValidator();

/**
 * JWT Validator factory function
 * 
 * Creates a new JWT validator instance. Useful for testing or when
 * multiple validator instances with different configurations are needed.
 * 
 * @returns A new JWTValidator instance
 */
export function createJWTValidator(): JWTValidator {
  return new JWTValidator();
}