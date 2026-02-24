/**
 * Middleware Module Exports
 * 
 * This module exports all middleware components for the JWT authentication system,
 * including the comprehensive authentication middleware and security logging.
 */

export {
  AuthenticationMiddleware,
  createAuthenticationMiddleware,
  isAuthenticatedRequest,
  getDeviceId,
  getUserId,
  type AuthenticatedRequest,
  type AuthMiddlewareConfig
} from './AuthenticationMiddleware.js';

export {
  SecurityLogger,
  createSecurityLogger,
  securityLogger,
  type SecurityLogEntry,
  type AuthEvent,
  type SecurityViolation,
  type RateLimitEvent,
  type DeviceEvent,
  type SecurityLoggerConfig
} from './SecurityLogger.js';

export {
  RateLimiter,
  createRateLimiterMiddleware,
  createEndpointRateLimiter,
  type RateLimitResult,
  type RateLimitConfig,
  type EndpointRateLimitConfig,
  type RateLimitEntry,
  type RequestRecord,
  type RateLimitViolation,
  type RateLimiterConfig
} from './RateLimiter.js';