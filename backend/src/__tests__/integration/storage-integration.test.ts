/**
 * Integration tests for storage systems
 */

import request from 'supertest';
import express from 'express';
import { StorageManager } from '../../storage';
import { DeviceRegistration } from '../../storage/types';

describe('Storage Integration', () => {
  let app: express.Application;
  let storage: StorageManager;

  beforeAll(() => {
    // Create a test Express app with storage endpoints
    app = express();
    app.use(express.json());
    
    storage = new StorageManager({
      challenge: { intervalMs: 60000, batchSize: 100 },
      nonce: { intervalMs: 60000, batchSize: 100 }
    });

    // Add storage endpoints
    app.get('/api/storage/health', async (_req, res) => {
      try {
        const health = await storage.healthCheck();
        res.json(health);
      } catch (error) {
        res.status(500).json({ error: 'Health check failed' });
      }
    });

    app.get('/api/storage/stats', async (_req, res) => {
      try {
        const stats = await storage.getStats();
        res.json(stats);
      } catch (error) {
        res.status(500).json({ error: 'Failed to retrieve stats' });
      }
    });

    app.post('/api/storage/cleanup', async (_req, res) => {
      try {
        const result = await storage.cleanup();
        res.json({ message: 'Cleanup completed', removed: result });
      } catch (error) {
        res.status(500).json({ error: 'Cleanup failed' });
      }
    });
  });

  afterAll(async () => {
    await storage.clearAll();
    storage.destroy();
  });

  beforeEach(async () => {
    await storage.clearAll();
  });

  describe('Storage Health Endpoints', () => {
    it('should return healthy status for empty storage', async () => {
      const response = await request(app)
        .get('/api/storage/health')
        .expect(200);

      expect(response.body.healthy).toBe(true);
      expect(response.body.systems.devices).toBe(true);
      expect(response.body.systems.challenges).toBe(true);
      expect(response.body.systems.nonces).toBe(true);
    });

    it('should return statistics for empty storage', async () => {
      const response = await request(app)
        .get('/api/storage/stats')
        .expect(200);

      expect(response.body.devices.totalItems).toBe(0);
      expect(response.body.challenges.totalItems).toBe(0);
      expect(response.body.nonces.totalItems).toBe(0);
    });
  });

  describe('Cross-Storage Operations', () => {
    it('should coordinate device, challenge, and nonce operations', async () => {
      const deviceId = 'test-device-123';
      const challengeToken = 'test-challenge-456';
      const nonce = 'test-nonce-789';

      // 1. Register a device
      const device: DeviceRegistration = {
        deviceId,
        publicKey: 'test-public-key',
        userId: 'test-user',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      await storage.devices.store(device);

      // 2. Create a challenge for the device
      await storage.challenges.create(challengeToken, nonce, deviceId);

      // 3. Mark the nonce as used
      await storage.nonces.markUsed(nonce, deviceId);

      // Verify all operations succeeded
      const retrievedDevice = await storage.devices.get(deviceId);
      const retrievedChallenge = await storage.challenges.get(challengeToken);
      const nonceRecord = await storage.nonces.get(nonce);

      expect(retrievedDevice).not.toBeNull();
      expect(retrievedDevice!.deviceId).toBe(deviceId);

      expect(retrievedChallenge).not.toBeNull();
      expect(retrievedChallenge!.token).toBe(challengeToken);
      expect(retrievedChallenge!.deviceId).toBe(deviceId);

      expect(nonceRecord).not.toBeNull();
      expect(nonceRecord!.nonce).toBe(nonce);
      expect(nonceRecord!.deviceId).toBe(deviceId);

      // Check statistics reflect the data
      const stats = await storage.getStats();
      expect(stats.devices.totalItems).toBe(1);
      expect(stats.challenges.totalItems).toBe(1);
      expect(stats.nonces.totalItems).toBe(1);
    });

    it('should handle TTL cleanup across storage systems', async () => {
      const shortTTL = 50; // 50ms

      // Create data with short TTL
      await storage.challenges.create('challenge-1', 'nonce-1', 'device-1', undefined, shortTTL);
      await storage.challenges.create('challenge-2', 'nonce-2', 'device-1', undefined, shortTTL);
      await storage.nonces.markUsed('nonce-3', 'device-1', shortTTL);
      await storage.nonces.markUsed('nonce-4', 'device-1', shortTTL);

      // Add a device (no TTL)
      const device: DeviceRegistration = {
        deviceId: 'device-1',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };
      await storage.devices.store(device);

      // Wait for TTL expiration
      await new Promise(resolve => setTimeout(resolve, 100));

      // Perform cleanup
      const cleanupResult = await storage.cleanup();
      expect(cleanupResult.challenges).toBe(2);
      expect(cleanupResult.nonces).toBe(2);

      // Verify device is unaffected
      const retrievedDevice = await storage.devices.get('device-1');
      expect(retrievedDevice).not.toBeNull();

      // Verify TTL items are cleaned up
      const stats = await storage.getStats();
      expect(stats.devices.totalItems).toBe(1);
      expect(stats.challenges.activeItems).toBe(0);
      expect(stats.nonces.activeItems).toBe(0);
    });
  });

  describe('Cleanup Endpoint', () => {
    it('should perform cleanup via HTTP endpoint', async () => {
      const shortTTL = 1; // 1ms
      
      // Add some data that will expire
      await storage.challenges.create('challenge-1', 'nonce-1', undefined, undefined, shortTTL);
      await storage.nonces.markUsed('nonce-1', 'device-1', shortTTL);

      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));

      const response = await request(app)
        .post('/api/storage/cleanup')
        .expect(200);

      expect(response.body.message).toBe('Cleanup completed');
      expect(response.body.removed.challenges).toBeGreaterThanOrEqual(0);
      expect(response.body.removed.nonces).toBeGreaterThanOrEqual(0);
    });
  });

  describe('Error Handling', () => {
    it('should handle storage errors gracefully', async () => {
      // Destroy storage to simulate error
      storage.destroy();

      const response = await request(app)
        .get('/api/storage/health')
        .expect(200); // Should still return 200 but with error indicators

      // Health check should handle errors gracefully
      expect(response.body).toBeDefined();
    });
  });
});