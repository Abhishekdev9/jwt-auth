/**
 * Central storage manager that coordinates all storage systems
 * Provides unified interface and lifecycle management
 */

import { DeviceKeyStorage } from './DeviceKeyStorage.js';
import { ChallengeStorage } from './ChallengeStorage.js';
import { NonceStorage } from './NonceStorage.js';
import { TTLCleanupOptions, StorageStats } from './types.js';

export interface StorageManagerOptions {
  challenge?: TTLCleanupOptions;
  nonce?: TTLCleanupOptions;
}

export interface AllStorageStats {
  devices: StorageStats;
  challenges: StorageStats;
  nonces: StorageStats;
  timestamp: Date;
}

export class StorageManager {
  public readonly devices: DeviceKeyStorage;
  public readonly challenges: ChallengeStorage;
  public readonly nonces: NonceStorage;

  constructor(options: StorageManagerOptions = {}) {
    this.devices = new DeviceKeyStorage();
    this.challenges = new ChallengeStorage(options.challenge);
    this.nonces = new NonceStorage(options.nonce);
  }

  /**
   * Get comprehensive statistics from all storage systems
   */
  async getStats(): Promise<AllStorageStats> {
    const [devices, challenges, nonces] = await Promise.all([
      this.devices.getStats(),
      this.challenges.getStats(),
      this.nonces.getStats()
    ]);

    return {
      devices,
      challenges,
      nonces,
      timestamp: new Date()
    };
  }

  /**
   * Perform manual cleanup on all TTL-based storage systems
   */
  async cleanup(): Promise<{ challenges: number; nonces: number }> {
    const [challengesRemoved, noncesRemoved] = await Promise.all([
      this.challenges.cleanup(),
      this.nonces.cleanup()
    ]);

    return {
      challenges: challengesRemoved,
      nonces: noncesRemoved
    };
  }

  /**
   * Clear all storage systems (for testing)
   */
  async clearAll(): Promise<void> {
    await Promise.all([
      this.devices.clear(),
      this.challenges.clear(),
      this.nonces.clear()
    ]);
  }

  /**
   * Graceful shutdown - stop all cleanup timers
   */
  destroy(): void {
    this.challenges.destroy();
    this.nonces.destroy();
  }

  /**
   * Health check for all storage systems
   */
  async healthCheck(): Promise<{
    healthy: boolean;
    systems: {
      devices: boolean;
      challenges: boolean;
      nonces: boolean;
    };
    stats: AllStorageStats;
  }> {
    try {
      const stats = await this.getStats();

      // Basic health checks
      const devicesHealthy = stats.devices.totalItems >= 0;
      const challengesHealthy = stats.challenges.totalItems >= 0;
      const noncesHealthy = stats.nonces.totalItems >= 0;

      const allHealthy = devicesHealthy && challengesHealthy && noncesHealthy;

      return {
        healthy: allHealthy,
        systems: {
          devices: devicesHealthy,
          challenges: challengesHealthy,
          nonces: noncesHealthy
        },
        stats
      };
    } catch (error) {
      return {
        healthy: false,
        systems: {
          devices: false,
          challenges: false,
          nonces: false
        },
        stats: {
          devices: { totalItems: -1, expiredItems: -1, activeItems: -1, lastCleanup: new Date() },
          challenges: { totalItems: -1, expiredItems: -1, activeItems: -1, lastCleanup: new Date() },
          nonces: { totalItems: -1, expiredItems: -1, activeItems: -1, lastCleanup: new Date() },
          timestamp: new Date()
        }
      };
    }
  }
}