/**
 * ChallengeValidator - Manages challenge tokens for authentication flow
 * 
 * Implements challenge token generation with 30-second TTL, challenge storage
 * and expiration tracking, single-use enforcement, and automatic cleanup.
 * 
 * Requirements: 2.1, 2.2, 2.3, 2.4, 2.5
 */

import { randomBytes } from 'crypto';
import { ChallengeStorage } from '../storage/ChallengeStorage.js';

export interface Challenge {
  token: string;
  nonce: string;
  createdAt: Date;
  expiresAt: Date;
  used: boolean;
}

export interface ChallengeResponse {
  challenge: string;
  nonce: string;
  expiresAt: Date;
  serverTimestamp: Date;
}

export class ChallengeValidator {
  private readonly challengeStorage: ChallengeStorage;
  private readonly defaultTTL = 30 * 1000; // 30 seconds in milliseconds

  constructor(challengeStorage?: ChallengeStorage) {
    this.challengeStorage = challengeStorage || new ChallengeStorage();
  }

  /**
   * Generate a new challenge token with nonce
   * Requirement 2.1: Challenge token must be requested before authenticated requests
   * Requirement 2.2: Generate unique challenge with 30-second TTL
   */
  async generateChallenge(deviceId?: string, ipAddress?: string): Promise<Challenge> {
    // Generate cryptographically secure random challenge token
    const challengeToken = this.generateSecureToken();

    // Generate cryptographically secure random nonce
    const nonce = this.generateSecureToken();

    // Create challenge with 30-second TTL
    const storedChallenge = await this.challengeStorage.create(
      challengeToken,
      nonce,
      deviceId,
      ipAddress,
      this.defaultTTL
    );

    return {
      token: storedChallenge.token,
      nonce: storedChallenge.nonce,
      createdAt: storedChallenge.createdAt,
      expiresAt: storedChallenge.expiresAt,
      used: storedChallenge.used
    };
  }

  /**
   * Validate a challenge token
   * Requirement 2.3: Reject requests with expired challenges
   * Requirement 2.4: Ensure each challenge can only be used once
   */
  async validateChallenge(challengeToken: string): Promise<boolean> {
    // Check if challenge exists, is not expired, and not used
    return await this.challengeStorage.validate(challengeToken);
  }

  /**
   * Mark a challenge as used (single-use enforcement)
   * Requirement 2.5: Immediately invalidate challenge after use
   */
  async markChallengeUsed(challengeToken: string): Promise<void> {
    const success = await this.challengeStorage.markUsed(challengeToken);
    if (!success) {
      throw new Error('Challenge not found, expired, or already used');
    }
  }

  /**
   * Get challenge details (for verification purposes)
   */
  async getChallenge(challengeToken: string): Promise<Challenge | null> {
    const storedChallenge = await this.challengeStorage.get(challengeToken);
    if (!storedChallenge) {
      return null;
    }

    return {
      token: storedChallenge.token,
      nonce: storedChallenge.nonce,
      createdAt: storedChallenge.createdAt,
      expiresAt: storedChallenge.expiresAt,
      used: storedChallenge.used
    };
  }

  /**
   * Validate and consume a challenge in one operation
   * This is the primary method for authentication flow
   */
  async validateAndConsumeChallenge(challengeToken: string): Promise<Challenge> {
    // First validate the challenge
    const isValid = await this.validateChallenge(challengeToken);
    if (!isValid) {
      throw new Error('Invalid, expired, or already used challenge');
    }

    // Get challenge details before marking as used
    const challenge = await this.getChallenge(challengeToken);
    if (!challenge) {
      throw new Error('Challenge not found');
    }

    // Mark as used (single-use enforcement)
    await this.markChallengeUsed(challengeToken);

    return challenge;
  }

  /**
   * Clean up expired challenges
   * Called automatically by storage layer, but can be called manually
   */
  async cleanupExpiredChallenges(): Promise<number> {
    return await this.challengeStorage.cleanup();
  }

  /**
   * Get challenges for a specific device (for monitoring/debugging)
   */
  async getChallengesForDevice(deviceId: string): Promise<Challenge[]> {
    const storedChallenges = await this.challengeStorage.getByDeviceId(deviceId);
    return storedChallenges.map(stored => ({
      token: stored.token,
      nonce: stored.nonce,
      createdAt: stored.createdAt,
      expiresAt: stored.expiresAt,
      used: stored.used
    }));
  }

  /**
   * Create a challenge response for API endpoints
   */
  createChallengeResponse(challenge: Challenge): ChallengeResponse {
    return {
      challenge: challenge.token,
      nonce: challenge.nonce,
      expiresAt: challenge.expiresAt,
      serverTimestamp: new Date()
    };
  }

  /**
   * Validate challenge format (basic format validation)
   */
  validateChallengeFormat(challengeToken: string): boolean {
    // Challenge tokens should be hex strings of specific length (64 characters for 32 bytes)
    const hexPattern = /^[a-f0-9]{64}$/i;
    return hexPattern.test(challengeToken);
  }

  /**
   * Generate cryptographically secure random token
   * Uses 32 bytes (256 bits) of entropy
   */
  private generateSecureToken(): string {
    return randomBytes(32).toString('hex');
  }

  /**
   * Get storage statistics (for monitoring)
   */
  async getStats() {
    return await this.challengeStorage.getStats();
  }

  /**
   * Clear all challenges (for testing)
   */
  async clear(): Promise<void> {
    await this.challengeStorage.clear();
  }

  /**
   * Destroy the validator and cleanup resources
   */
  destroy(): void {
    this.challengeStorage.destroy();
  }
}