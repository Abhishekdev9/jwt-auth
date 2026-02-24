/**
 * In-memory storage for challenge tokens with TTL cleanup
 * Implements automatic expiration and cleanup mechanisms
 */

import { StoredChallenge, TTLCleanupOptions, StorageStats } from './types.js';

export class ChallengeStorage {
  private challenges: Map<string, StoredChallenge> = new Map();
  private cleanupInterval: NodeJS.Timeout | null = null;
  private readonly defaultTTL = 30 * 1000; // 30 seconds in milliseconds
  private lastCleanup: Date = new Date();

  constructor(private options: TTLCleanupOptions = {}) {
    const intervalMs = options.intervalMs || 10000; // Default 10 seconds cleanup interval
    this.startCleanupTimer(intervalMs);
  }

  /**
   * Store a challenge token
   */
  async store(challenge: StoredChallenge): Promise<void> {
    this.challenges.set(challenge.token, { ...challenge });
  }

  /**
   * Create and store a new challenge
   */
  async create(
    token: string,
    nonce: string,
    deviceId?: string | undefined,
    ipAddress?: string | undefined,
    ttlMs: number = this.defaultTTL
  ): Promise<StoredChallenge> {
    const now = new Date();
    const challenge: StoredChallenge = {
      token,
      nonce,
      deviceId,
      createdAt: now,
      expiresAt: new Date(now.getTime() + ttlMs),
      used: false,
      ipAddress
    };

    await this.store(challenge);
    return { ...challenge };
  }

  /**
   * Retrieve a challenge by token
   */
  async get(token: string): Promise<StoredChallenge | null> {
    const challenge = this.challenges.get(token);
    if (!challenge) {
      return null;
    }

    // Check if expired
    if (this.isExpired(challenge)) {
      this.challenges.delete(token);
      return null;
    }

    return { ...challenge };
  }

  /**
   * Mark a challenge as used
   */
  async markUsed(token: string): Promise<boolean> {
    const challenge = this.challenges.get(token);
    if (!challenge) {
      return false;
    }

    // Check if expired
    if (this.isExpired(challenge)) {
      this.challenges.delete(token);
      return false;
    }

    // Check if already used
    if (challenge.used) {
      return false;
    }

    challenge.used = true;
    return true;
  }

  /**
   * Validate a challenge (exists, not expired, not used)
   */
  async validate(token: string): Promise<boolean> {
    const challenge = this.challenges.get(token);
    if (!challenge) {
      return false;
    }

    // Check if expired
    if (this.isExpired(challenge)) {
      this.challenges.delete(token);
      return false;
    }

    // Check if already used
    return !challenge.used;
  }

  /**
   * Remove a challenge
   */
  async remove(token: string): Promise<boolean> {
    return this.challenges.delete(token);
  }

  /**
   * Get all challenges for a device (for debugging/monitoring)
   */
  async getByDeviceId(deviceId: string): Promise<StoredChallenge[]> {
    const challenges: StoredChallenge[] = [];

    for (const challenge of this.challenges.values()) {
      if (challenge.deviceId === deviceId && !this.isExpired(challenge)) {
        challenges.push({ ...challenge });
      }
    }

    return challenges;
  }

  /**
   * Manual cleanup of expired challenges
   */
  async cleanup(): Promise<number> {
    const batchSize = this.options.batchSize || 100;
    let removedCount = 0;
    let processedCount = 0;

    for (const [token, challenge] of this.challenges.entries()) {
      if (processedCount >= batchSize) {
        break;
      }

      if (this.isExpired(challenge)) {
        this.challenges.delete(token);
        removedCount++;
      }

      processedCount++;
    }

    this.lastCleanup = new Date();
    return removedCount;
  }

  /**
   * Get storage statistics
   */
  async getStats(): Promise<StorageStats> {
    const totalItems = this.challenges.size;
    let expiredItems = 0;
    let activeItems = 0;

    for (const challenge of this.challenges.values()) {
      if (this.isExpired(challenge)) {
        expiredItems++;
      } else {
        activeItems++;
      }
    }

    return {
      totalItems,
      expiredItems,
      activeItems,
      lastCleanup: this.lastCleanup
    };
  }

  /**
   * Clear all challenges (for testing)
   */
  async clear(): Promise<void> {
    this.challenges.clear();
  }

  /**
   * Stop cleanup timer (for graceful shutdown)
   */
  destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = null;
    }
  }

  /**
   * Check if a challenge is expired
   */
  private isExpired(challenge: StoredChallenge): boolean {
    return new Date() > challenge.expiresAt;
  }

  /**
   * Start automatic cleanup timer
   */
  private startCleanupTimer(intervalMs: number): void {
    this.cleanupInterval = setInterval(async () => {
      try {
        await this.cleanup();
      } catch (error) {
        console.error('Challenge cleanup error:', error);
      }
    }, intervalMs);

    // Don't keep the process alive just for cleanup
    this.cleanupInterval.unref();
  }
}