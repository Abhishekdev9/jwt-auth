/**
 * Unit tests for NonceStorage
 */

import { NonceStorage } from '../../storage/NonceStorage';

describe('NonceStorage', () => {
  let storage: NonceStorage;

  beforeEach(() => {
    storage = new NonceStorage({ intervalMs: 60000 }); // Longer interval for tests
  });

  afterEach(async () => {
    await storage.clear();
    storage.destroy();
  });

  describe('Nonce Uniqueness', () => {
    it('should identify unique nonce as unique', async () => {
      const isUnique = await storage.isUnique('nonce-123');
      expect(isUnique).toBe(true);
    });

    it('should identify used nonce as not unique', async () => {
      await storage.markUsed('nonce-123');
      const isUnique = await storage.isUnique('nonce-123');
      expect(isUnique).toBe(false);
    });

    it('should identify expired nonce as unique again', async () => {
      const shortTTL = 1; // 1ms
      await storage.markUsed('nonce-123', 'device-456', shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const isUnique = await storage.isUnique('nonce-123');
      expect(isUnique).toBe(true);
    });
  });

  describe('Nonce Usage Tracking', () => {
    it('should mark nonce as used', async () => {
      const marked = await storage.markUsed('nonce-123', 'device-456');
      expect(marked).toBe(true);
      
      const record = await storage.get('nonce-123');
      expect(record).not.toBeNull();
      expect(record!.nonce).toBe('nonce-123');
      expect(record!.deviceId).toBe('device-456');
    });

    it('should not mark already used nonce', async () => {
      await storage.markUsed('nonce-123');
      const marked = await storage.markUsed('nonce-123');
      expect(marked).toBe(false);
    });

    it('should validate and mark nonce in one operation', async () => {
      const result = await storage.validateAndMark('nonce-123', 'device-456');
      expect(result).toBe(true);
      
      // Should not be able to use again
      const result2 = await storage.validateAndMark('nonce-123', 'device-456');
      expect(result2).toBe(false);
    });
  });

  describe('TTL and Expiration', () => {
    it('should create nonce with custom TTL', async () => {
      const shortTTL = 100; // 100ms
      await storage.markUsed('nonce-123', 'device-456', shortTTL);
      
      const record = await storage.get('nonce-123');
      expect(record!.expiresAt.getTime()).toBeLessThan(Date.now() + 200);
    });

    it('should automatically remove expired nonces on get', async () => {
      const shortTTL = 1; // 1ms
      await storage.markUsed('nonce-123', 'device-456', shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const record = await storage.get('nonce-123');
      expect(record).toBeNull();
    });
  });

  describe('Device-based Queries', () => {
    it('should retrieve nonces by device ID', async () => {
      await storage.markUsed('nonce-1', 'device-123');
      await storage.markUsed('nonce-2', 'device-123');
      await storage.markUsed('nonce-3', 'device-456');
      
      const deviceNonces = await storage.getByDeviceId('device-123');
      expect(deviceNonces).toHaveLength(2);
      expect(deviceNonces.map(n => n.nonce)).toContain('nonce-1');
      expect(deviceNonces.map(n => n.nonce)).toContain('nonce-2');
    });

    it('should not return expired nonces in device query', async () => {
      const shortTTL = 1; // 1ms
      await storage.markUsed('nonce-1', 'device-123', shortTTL);
      await storage.markUsed('nonce-2', 'device-123');
      
      // Wait for first nonce to expire
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const deviceNonces = await storage.getByDeviceId('device-123');
      expect(deviceNonces).toHaveLength(1);
      expect(deviceNonces[0]?.nonce).toBe('nonce-2');
    });
  });

  describe('Cleanup Operations', () => {
    it('should manually clean up expired nonces', async () => {
      const shortTTL = 1; // 1ms
      await storage.markUsed('nonce-1', 'device-123', shortTTL);
      await storage.markUsed('nonce-2', 'device-123', shortTTL);
      await storage.markUsed('nonce-3', 'device-123'); // Normal TTL
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const removedCount = await storage.cleanup();
      expect(removedCount).toBe(2);
      
      // Only the non-expired nonce should remain
      const remaining = await storage.get('nonce-3');
      expect(remaining).not.toBeNull();
    });

    it('should provide accurate statistics', async () => {
      const shortTTL = 1; // 1ms
      await storage.markUsed('nonce-1', 'device-123', shortTTL);
      await storage.markUsed('nonce-2', 'device-123');
      await storage.markUsed('nonce-3', 'device-123');
      
      // Wait for one to expire
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const stats = await storage.getStats();
      expect(stats.totalItems).toBe(3);
      expect(stats.activeItems).toBe(2);
      expect(stats.expiredItems).toBe(1);
    });
  });

  describe('Storage Management', () => {
    it('should remove specific nonce', async () => {
      await storage.markUsed('nonce-123');
      const removed = await storage.remove('nonce-123');
      expect(removed).toBe(true);
      
      const record = await storage.get('nonce-123');
      expect(record).toBeNull();
    });

    it('should clear all nonces', async () => {
      await storage.markUsed('nonce-1');
      await storage.markUsed('nonce-2');
      
      await storage.clear();
      
      const stats = await storage.getStats();
      expect(stats.totalItems).toBe(0);
    });
  });

  describe('Nonce Generation', () => {
    it('should generate unique nonces', () => {
      const nonce1 = NonceStorage.generateNonce();
      const nonce2 = NonceStorage.generateNonce();
      
      expect(nonce1).not.toBe(nonce2);
      expect(nonce1).toMatch(/^[0-9a-f]{32}$/); // 32 hex characters
      expect(nonce2).toMatch(/^[0-9a-f]{32}$/);
    });

    it('should generate nonces with proper entropy', () => {
      const nonces = new Set();
      const count = 1000;
      
      for (let i = 0; i < count; i++) {
        nonces.add(NonceStorage.generateNonce());
      }
      
      // Should have generated unique nonces (very high probability)
      expect(nonces.size).toBe(count);
    });
  });
});