/**
 * Unit tests for StorageManager
 */

import { StorageManager } from '../../storage/StorageManager';
import { DeviceRegistration } from '../../storage/types';

describe('StorageManager', () => {
  let manager: StorageManager;

  beforeEach(() => {
    manager = new StorageManager({
      challenge: { intervalMs: 60000, batchSize: 50 },
      nonce: { intervalMs: 60000, batchSize: 50 }
    });
  });

  afterEach(async () => {
    await manager.clearAll();
    manager.destroy();
  });

  describe('Initialization', () => {
    it('should initialize all storage systems', () => {
      expect(manager.devices).toBeDefined();
      expect(manager.challenges).toBeDefined();
      expect(manager.nonces).toBeDefined();
    });
  });

  describe('Statistics', () => {
    it('should provide comprehensive statistics', async () => {
      // Add some test data
      const device: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      
      await manager.devices.store(device);
      await manager.challenges.create('challenge-123', 'nonce-456');
      await manager.nonces.markUsed('nonce-789');

      const stats = await manager.getStats();
      
      expect(stats.devices.totalItems).toBe(1);
      expect(stats.challenges.totalItems).toBe(1);
      expect(stats.nonces.totalItems).toBe(1);
      expect(stats.timestamp).toBeInstanceOf(Date);
    });

    it('should handle empty storage systems', async () => {
      const stats = await manager.getStats();
      
      expect(stats.devices.totalItems).toBe(0);
      expect(stats.challenges.totalItems).toBe(0);
      expect(stats.nonces.totalItems).toBe(0);
    });
  });

  describe('Cleanup Operations', () => {
    it('should perform cleanup on TTL-based storage systems', async () => {
      const shortTTL = 1; // 1ms
      
      // Add some data that will expire
      await manager.challenges.create('challenge-1', 'nonce-1', undefined, undefined, shortTTL);
      await manager.challenges.create('challenge-2', 'nonce-2', undefined, undefined, shortTTL);
      await manager.nonces.markUsed('nonce-1', 'device-123', shortTTL);
      await manager.nonces.markUsed('nonce-2', 'device-123', shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const result = await manager.cleanup();
      
      expect(result.challenges).toBe(2);
      expect(result.nonces).toBe(2);
    });

    it('should not affect device storage during cleanup', async () => {
      const device: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      
      await manager.devices.store(device);
      await manager.cleanup();
      
      const retrieved = await manager.devices.get('device-123');
      expect(retrieved).not.toBeNull();
    });
  });

  describe('Health Check', () => {
    it('should report healthy status for functioning systems', async () => {
      const health = await manager.healthCheck();
      
      expect(health.healthy).toBe(true);
      expect(health.systems.devices).toBe(true);
      expect(health.systems.challenges).toBe(true);
      expect(health.systems.nonces).toBe(true);
      expect(health.stats).toBeDefined();
    });

    it('should include statistics in health check', async () => {
      // Add some test data
      const device: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      
      await manager.devices.store(device);
      
      const health = await manager.healthCheck();
      
      expect(health.stats.devices.totalItems).toBe(1);
      expect(health.stats.timestamp).toBeInstanceOf(Date);
    });
  });

  describe('Storage Management', () => {
    it('should clear all storage systems', async () => {
      // Add test data to all systems
      const device: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      
      await manager.devices.store(device);
      await manager.challenges.create('challenge-123', 'nonce-456');
      await manager.nonces.markUsed('nonce-789');
      
      await manager.clearAll();
      
      const stats = await manager.getStats();
      expect(stats.devices.totalItems).toBe(0);
      expect(stats.challenges.totalItems).toBe(0);
      expect(stats.nonces.totalItems).toBe(0);
    });
  });

  describe('Integration', () => {
    it('should coordinate between storage systems', async () => {
      const deviceId = 'device-123';
      const challengeToken = 'challenge-456';
      const nonce = 'nonce-789';
      
      // Store device
      const device: DeviceRegistration = {
        deviceId,
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      await manager.devices.store(device);
      
      // Create challenge
      await manager.challenges.create(challengeToken, nonce, deviceId);
      
      // Mark nonce as used
      await manager.nonces.markUsed(nonce, deviceId);
      
      // Verify all systems have the related data
      const retrievedDevice = await manager.devices.get(deviceId);
      const retrievedChallenge = await manager.challenges.get(challengeToken);
      const nonceRecord = await manager.nonces.get(nonce);
      
      expect(retrievedDevice).not.toBeNull();
      expect(retrievedChallenge).not.toBeNull();
      expect(nonceRecord).not.toBeNull();
      
      expect(retrievedChallenge!.deviceId).toBe(deviceId);
      expect(nonceRecord!.deviceId).toBe(deviceId);
    });
  });
});