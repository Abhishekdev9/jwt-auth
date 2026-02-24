/**
 * NonceManager - Prevents replay attacks through nonce uniqueness tracking
 * 
 * This class provides high-level nonce management with replay attack detection,
 * logging, and automatic cleanup. It uses NonceStorage for persistence and
 * implements the security requirements for temporal controls.
 */

import { NonceStorage } from '../storage/NonceStorage.js';

export interface NonceValidationResult {
  isValid: boolean;
  isReplayAttack: boolean;
  reason?: string;
}

export interface ReplayAttackEvent {
  nonce: string;
  deviceId?: string | undefined;
  timestamp: Date;
  ipAddress?: string | undefined;
  userAgent?: string | undefined;
}

export class NonceManager {
  private readonly TTL_MS = 30 * 1000; // 30 seconds in milliseconds

  constructor(
    private nonceStorage: NonceStorage,
    private logger?: (event: ReplayAttackEvent) => void
  ) { }

  /**
   * Validate a nonce for uniqueness and TTL compliance
   * This is the main method for nonce validation during request processing
   */
  async validateNonce(
    nonce: string,
    deviceId?: string,
    ipAddress?: string,
    userAgent?: string
  ): Promise<NonceValidationResult> {
    try {
      // Check if nonce is unique (not used before)
      const isUnique = await this.nonceStorage.isUnique(nonce);

      if (!isUnique) {
        // This is a replay attack - nonce has been used before
        const replayEvent: ReplayAttackEvent = {
          nonce,
          deviceId,
          timestamp: new Date(),
          ipAddress,
          userAgent
        };

        // Log the replay attack
        if (this.logger) {
          this.logger(replayEvent);
        }

        return {
          isValid: false,
          isReplayAttack: true,
          reason: 'Nonce has been used before'
        };
      }

      // Nonce is unique, mark it as used
      const marked = await this.nonceStorage.markUsed(nonce, deviceId, this.TTL_MS);

      if (!marked) {
        // This shouldn't happen if isUnique returned true, but handle it
        return {
          isValid: false,
          isReplayAttack: true,
          reason: 'Failed to mark nonce as used'
        };
      }

      return {
        isValid: true,
        isReplayAttack: false
      };

    } catch (error) {
      // Log error but don't expose internal details
      console.error('NonceManager validation error:', error);

      return {
        isValid: false,
        isReplayAttack: false,
        reason: 'Internal validation error'
      };
    }
  }

  /**
   * Check if a nonce is unique without marking it as used
   * Useful for pre-validation scenarios
   */
  async isNonceUnique(nonce: string): Promise<boolean> {
    try {
      return await this.nonceStorage.isUnique(nonce);
    } catch (error) {
      console.error('NonceManager uniqueness check error:', error);
      return false; // Fail securely
    }
  }

  /**
   * Mark a nonce as used with the configured TTL
   * This method should only be called after successful validation
   */
  async markNonceUsed(nonce: string, deviceId?: string): Promise<void> {
    try {
      await this.nonceStorage.markUsed(nonce, deviceId, this.TTL_MS);
    } catch (error) {
      console.error('NonceManager mark used error:', error);
      throw new Error('Failed to mark nonce as used');
    }
  }

  /**
   * Generate a cryptographically secure nonce
   * Uses the static method from NonceStorage for consistency
   */
  generateNonce(): string {
    return NonceStorage.generateNonce();
  }

  /**
   * Manually trigger cleanup of expired nonces
   * This is automatically handled by NonceStorage, but can be called manually
   */
  async cleanupExpiredNonces(): Promise<number> {
    try {
      return await this.nonceStorage.cleanup();
    } catch (error) {
      console.error('NonceManager cleanup error:', error);
      return 0;
    }
  }

  /**
   * Get nonce statistics for monitoring
   */
  async getStats() {
    try {
      return await this.nonceStorage.getStats();
    } catch (error) {
      console.error('NonceManager stats error:', error);
      return {
        totalItems: 0,
        expiredItems: 0,
        activeItems: 0,
        lastCleanup: new Date()
      };
    }
  }

  /**
   * Get all nonces for a specific device (for debugging/monitoring)
   */
  async getNoncesForDevice(deviceId: string) {
    try {
      return await this.nonceStorage.getByDeviceId(deviceId);
    } catch (error) {
      console.error('NonceManager device nonces error:', error);
      return [];
    }
  }

  /**
   * Validate nonce format
   * Ensures nonce meets expected format requirements
   */
  validateNonceFormat(nonce: string): boolean {
    // Nonce should be a 64-character hex string (32 bytes)
    const nonceRegex = /^[a-f0-9]{64}$/i;
    return nonceRegex.test(nonce);
  }

  /**
   * Create a comprehensive nonce validation that includes format checking
   */
  async validateNonceComprehensive(
    nonce: string,
    deviceId?: string,
    ipAddress?: string,
    userAgent?: string
  ): Promise<NonceValidationResult> {
    // First check format
    if (!this.validateNonceFormat(nonce)) {
      return {
        isValid: false,
        isReplayAttack: false,
        reason: 'Invalid nonce format'
      };
    }

    // Then check uniqueness and mark as used
    return await this.validateNonce(nonce, deviceId, ipAddress, userAgent);
  }

  /**
   * Get the configured TTL in milliseconds
   */
  getTTL(): number {
    return this.TTL_MS;
  }

  /**
   * Clear all nonces (for testing purposes only)
   */
  async clearAll(): Promise<void> {
    try {
      await this.nonceStorage.clear();
    } catch (error) {
      console.error('NonceManager clear error:', error);
    }
  }
}