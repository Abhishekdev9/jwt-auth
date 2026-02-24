/**
 * In-memory storage for nonces with TTL cleanup
 * Prevents replay attacks by tracking used nonces
 */

import { NonceRecord, TTLCleanupOptions, StorageStats } from './types.js';

export class NonceStorage {
  private nonces: Map<string, NonceRecord> = new Map();
  private cleanupInterval: NodeJS.Timeout | null = null;
  private readonly defaultTTL = 30 * 1000; // 30 seconds in milliseconds
  private lastCleanup: Date = new Date();

  constructor(private options: TTLCleanupOptions = {}) {
    const intervalMs = options.intervalMs || 10000; // Default 10 seconds cleanup interval
    this.startCleanupTimer(intervalMs);
  }

  /**
   * Check if a nonce is unique (not used before)
   */
  async isUnique(nonce: string): Promise<boolean> {
    const record = this.nonces.get(nonce);
    if (!record) {
      return true;
    }

    // Check if expired (auto-cleanup)
    if (this.isExpired(record)) {
      this.nonces.delete(nonce);
      return true;
    }

    return false; // Nonce exists and is not expired
  }

  /**
   * Mark a nonce as used
   */
  async markUsed(
    nonce: string,
    deviceId?: string | undefined,
    ttlMs: number = this.defaultTTL
  ): Promise<boolean> {
    // Check if already used
    if (!await this.isUnique(nonce)) {
      return false; // Nonce already used
    }

    const now = new Date();
    const record: NonceRecord = {
      nonce,
      deviceId,
      usedAt: now,
      expiresAt: new Date(now.getTime() + ttlMs)
    };

    this.nonces.set(nonce, record);
    return true;
  }

  /**
   * Validate and mark a nonce as used in one operation
   */
  async validateAndMark(
    nonce: string,
    deviceId?: string | undefined,
    ttlMs: number = this.defaultTTL
  ): Promise<boolean> {
    return await this.markUsed(nonce, deviceId, ttlMs);
  }

  /**
   * Get nonce record (for debugging/monitoring)
   */
  async get(nonce: string): Promise<NonceRecord | null> {
    const record = this.nonces.get(nonce);
    if (!record) {
      return null;
    }

    // Check if expired
    if (this.isExpired(record)) {
      this.nonces.delete(nonce);
      return null;
    }

    return { ...record };
  }

  /**
   * Get all nonces for a device (for debugging/monitoring)
   */
  async getByDeviceId(deviceId: string): Promise<NonceRecord[]> {
    const records: NonceRecord[] = [];

    for (const record of this.nonces.values()) {
      if (record.deviceId === deviceId && !this.isExpired(record)) {
        records.push({ ...record });
      }
    }

    return records;
  }

  /**
   * Remove a specific nonce
   */
  async remove(nonce: string): Promise<boolean> {
    return this.nonces.delete(nonce);
  }

  /**
   * Manual cleanup of expired nonces
   */
  async cleanup(): Promise<number> {
    const batchSize = this.options.batchSize || 100;
    let removedCount = 0;
    let processedCount = 0;

    for (const [nonce, record] of this.nonces.entries()) {
      if (processedCount >= batchSize) {
        break;
      }

      if (this.isExpired(record)) {
        this.nonces.delete(nonce);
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
    const totalItems = this.nonces.size;
    let expiredItems = 0;
    let activeItems = 0;

    for (const record of this.nonces.values()) {
      if (this.isExpired(record)) {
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
   * Clear all nonces (for testing)
   */
  async clear(): Promise<void> {
    this.nonces.clear();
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
   * Generate a cryptographically secure nonce
   */
  static generateNonce(): string {
    // Generate 16 bytes of random data and convert to hex
    const bytes = new Uint8Array(16);

    // Use crypto.getRandomValues if available (browser/Node.js with crypto)
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(bytes);
    } else {
      // Fallback for Node.js
      const nodeCrypto = require('crypto');
      const randomBytes = nodeCrypto.randomBytes(16);
      bytes.set(randomBytes);
    }

    return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  }

  /**
   * Check if a nonce record is expired
   */
  private isExpired(record: NonceRecord): boolean {
    return new Date() > record.expiresAt;
  }

  /**
   * Start automatic cleanup timer
   */
  private startCleanupTimer(intervalMs: number): void {
    this.cleanupInterval = setInterval(async () => {
      try {
        await this.cleanup();
      } catch (error) {
        console.error('Nonce cleanup error:', error);
      }
    }, intervalMs);

    // Don't keep the process alive just for cleanup
    this.cleanupInterval.unref();
  }
}