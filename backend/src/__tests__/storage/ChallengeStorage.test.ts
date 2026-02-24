/**
 * Unit tests for ChallengeStorage
 */

import { ChallengeStorage } from '../../storage/ChallengeStorage';

describe('ChallengeStorage', () => {
  let storage: ChallengeStorage;

  beforeEach(() => {
    storage = new ChallengeStorage({ intervalMs: 60000 }); // Longer interval for tests
  });

  afterEach(async () => {
    await storage.clear();
    storage.destroy();
  });

  describe('Challenge Creation and Storage', () => {
    it('should create and store a challenge', async () => {
      const challenge = await storage.create('token-123', 'nonce-456', 'device-789');
      
      expect(challenge.token).toBe('token-123');
      expect(challenge.nonce).toBe('nonce-456');
      expect(challenge.deviceId).toBe('device-789');
      expect(challenge.used).toBe(false);
      expect(challenge.expiresAt.getTime()).toBeGreaterThan(Date.now());
    });

    it('should retrieve a stored challenge', async () => {
      await storage.create('token-123', 'nonce-456');
      const retrieved = await storage.get('token-123');
      
      expect(retrieved).not.toBeNull();
      expect(retrieved!.token).toBe('token-123');
      expect(retrieved!.nonce).toBe('nonce-456');
    });

    it('should return null for non-existent challenge', async () => {
      const result = await storage.get('non-existent');
      expect(result).toBeNull();
    });
  });

  describe('Challenge Validation', () => {
    it('should validate unused, non-expired challenge', async () => {
      await storage.create('token-123', 'nonce-456');
      const isValid = await storage.validate('token-123');
      expect(isValid).toBe(true);
    });

    it('should invalidate used challenge', async () => {
      await storage.create('token-123', 'nonce-456');
      await storage.markUsed('token-123');
      
      const isValid = await storage.validate('token-123');
      expect(isValid).toBe(false);
    });

    it('should invalidate non-existent challenge', async () => {
      const isValid = await storage.validate('non-existent');
      expect(isValid).toBe(false);
    });
  });

  describe('Challenge Usage Tracking', () => {
    it('should mark challenge as used', async () => {
      await storage.create('token-123', 'nonce-456');
      const marked = await storage.markUsed('token-123');
      expect(marked).toBe(true);

      const challenge = await storage.get('token-123');
      expect(challenge!.used).toBe(true);
    });

    it('should not mark already used challenge', async () => {
      await storage.create('token-123', 'nonce-456');
      await storage.markUsed('token-123');
      
      const marked = await storage.markUsed('token-123');
      expect(marked).toBe(false);
    });

    it('should not mark non-existent challenge', async () => {
      const marked = await storage.markUsed('non-existent');
      expect(marked).toBe(false);
    });
  });

  describe('TTL and Expiration', () => {
    it('should create challenge with custom TTL', async () => {
      const shortTTL = 100; // 100ms
      const challenge = await storage.create('token-123', 'nonce-456', undefined, undefined, shortTTL);
      
      expect(challenge.expiresAt.getTime()).toBeLessThan(Date.now() + 200);
    });

    it('should automatically remove expired challenges on get', async () => {
      const shortTTL = 1; // 1ms
      await storage.create('token-123', 'nonce-456', undefined, undefined, shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const retrieved = await storage.get('token-123');
      expect(retrieved).toBeNull();
    });

    it('should not validate expired challenges', async () => {
      const shortTTL = 1; // 1ms
      await storage.create('token-123', 'nonce-456', undefined, undefined, shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const isValid = await storage.validate('token-123');
      expect(isValid).toBe(false);
    });
  });

  describe('Device-based Queries', () => {
    it('should retrieve challenges by device ID', async () => {
      await storage.create('token-1', 'nonce-1', 'device-123');
      await storage.create('token-2', 'nonce-2', 'device-123');
      await storage.create('token-3', 'nonce-3', 'device-456');
      
      const deviceChallenges = await storage.getByDeviceId('device-123');
      expect(deviceChallenges).toHaveLength(2);
      expect(deviceChallenges.map(c => c.token)).toContain('token-1');
      expect(deviceChallenges.map(c => c.token)).toContain('token-2');
    });

    it('should not return expired challenges in device query', async () => {
      const shortTTL = 1; // 1ms
      await storage.create('token-1', 'nonce-1', 'device-123', undefined, shortTTL);
      await storage.create('token-2', 'nonce-2', 'device-123');
      
      // Wait for first challenge to expire
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const deviceChallenges = await storage.getByDeviceId('device-123');
      expect(deviceChallenges).toHaveLength(1);
      expect(deviceChallenges[0]?.token).toBe('token-2');
    });
  });

  describe('Cleanup Operations', () => {
    it('should manually clean up expired challenges', async () => {
      const shortTTL = 1; // 1ms
      await storage.create('token-1', 'nonce-1', undefined, undefined, shortTTL);
      await storage.create('token-2', 'nonce-2', undefined, undefined, shortTTL);
      await storage.create('token-3', 'nonce-3'); // Normal TTL
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const removedCount = await storage.cleanup();
      expect(removedCount).toBe(2);
      
      // Only the non-expired challenge should remain
      const remaining = await storage.get('token-3');
      expect(remaining).not.toBeNull();
    });

    it('should provide accurate statistics', async () => {
      const shortTTL = 1; // 1ms
      await storage.create('token-1', 'nonce-1', undefined, undefined, shortTTL);
      await storage.create('token-2', 'nonce-2');
      await storage.create('token-3', 'nonce-3');
      
      // Wait for one to expire
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const stats = await storage.getStats();
      expect(stats.totalItems).toBe(3);
      expect(stats.activeItems).toBe(2);
      expect(stats.expiredItems).toBe(1);
    });
  });

  describe('Storage Management', () => {
    it('should remove specific challenge', async () => {
      await storage.create('token-123', 'nonce-456');
      const removed = await storage.remove('token-123');
      expect(removed).toBe(true);
      
      const retrieved = await storage.get('token-123');
      expect(retrieved).toBeNull();
    });

    it('should clear all challenges', async () => {
      await storage.create('token-1', 'nonce-1');
      await storage.create('token-2', 'nonce-2');
      
      await storage.clear();
      
      const stats = await storage.getStats();
      expect(stats.totalItems).toBe(0);
    });
  });
});