/**
 * Unit tests for DeviceKeyStorage
 */

import { DeviceKeyStorage } from '../../storage/DeviceKeyStorage';
import { DeviceRegistration } from '../../storage/types';

describe('DeviceKeyStorage', () => {
  let storage: DeviceKeyStorage;

  beforeEach(() => {
    storage = new DeviceKeyStorage();
  });

  afterEach(async () => {
    await storage.clear();
  });

  describe('Basic CRUD Operations', () => {
    it('should store and retrieve a device registration', async () => {
      const registration: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-public-key',
        userId: 'user-456',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(registration);
      const retrieved = await storage.get('device-123');

      expect(retrieved).toEqual(registration);
    });

    it('should return null for non-existent device', async () => {
      const result = await storage.get('non-existent');
      expect(result).toBeNull();
    });

    it('should update last used timestamp', async () => {
      const registration: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-public-key',
        registeredAt: new Date(),
        lastUsed: new Date('2023-01-01'),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(registration);
      const updated = await storage.updateLastUsed('device-123');
      expect(updated).toBe(true);

      const retrieved = await storage.get('device-123');
      expect(retrieved!.lastUsed.getTime()).toBeGreaterThan(registration.lastUsed.getTime());
    });

    it('should return false when updating non-existent device', async () => {
      const result = await storage.updateLastUsed('non-existent');
      expect(result).toBe(false);
    });
  });

  describe('User-Device Mapping', () => {
    it('should retrieve devices by user ID', async () => {
      const device1: DeviceRegistration = {
        deviceId: 'device-1',
        publicKey: 'key-1',
        userId: 'user-123',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      const device2: DeviceRegistration = {
        deviceId: 'device-2',
        publicKey: 'key-2',
        userId: 'user-123',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(device1);
      await storage.store(device2);

      const userDevices = await storage.getByUserId('user-123');
      expect(userDevices).toHaveLength(2);
      expect(userDevices.map(d => d.deviceId)).toContain('device-1');
      expect(userDevices.map(d => d.deviceId)).toContain('device-2');
    });

    it('should return empty array for user with no devices', async () => {
      const result = await storage.getByUserId('non-existent-user');
      expect(result).toEqual([]);
    });
  });

  describe('Key Rotation', () => {
    it('should rotate device key and maintain history', async () => {
      const registration: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'old-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(registration);
      const rotated = await storage.rotateKey('device-123', 'new-key', 'Security update');
      expect(rotated).toBe(true);

      const retrieved = await storage.get('device-123');
      expect(retrieved!.publicKey).toBe('new-key');
      expect(retrieved!.keyRotationHistory).toHaveLength(1);
      expect(retrieved!.keyRotationHistory[0]?.reason).toBe('Security update');
    });

    it('should return false when rotating key for non-existent device', async () => {
      const result = await storage.rotateKey('non-existent', 'new-key');
      expect(result).toBe(false);
    });
  });

  describe('Device Management', () => {
    it('should deactivate a device', async () => {
      const registration: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(registration);
      const deactivated = await storage.deactivate('device-123');
      expect(deactivated).toBe(true);

      const retrieved = await storage.get('device-123');
      expect(retrieved!.isActive).toBe(false);
    });

    it('should check device existence and active status', async () => {
      const registration: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(registration);
      expect(await storage.exists('device-123')).toBe(true);
      expect(await storage.exists('non-existent')).toBe(false);

      await storage.deactivate('device-123');
      expect(await storage.exists('device-123')).toBe(false);
    });

    it('should remove a device and clean up user mapping', async () => {
      const registration: DeviceRegistration = {
        deviceId: 'device-123',
        publicKey: 'test-key',
        userId: 'user-456',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      await storage.store(registration);
      const removed = await storage.remove('device-123');
      expect(removed).toBe(true);

      const retrieved = await storage.get('device-123');
      expect(retrieved).toBeNull();

      const userDevices = await storage.getByUserId('user-456');
      expect(userDevices).toHaveLength(0);
    });
  });

  describe('Statistics', () => {
    it('should provide accurate storage statistics', async () => {
      const device1: DeviceRegistration = {
        deviceId: 'device-1',
        publicKey: 'key-1',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: true,
        keyRotationHistory: []
      };

      const device2: DeviceRegistration = {
        deviceId: 'device-2',
        publicKey: 'key-2',
        registeredAt: new Date(),
        lastUsed: new Date(),
        isActive: false,
        keyRotationHistory: []
      };

      await storage.store(device1);
      await storage.store(device2);

      const stats = await storage.getStats();
      expect(stats.totalItems).toBe(2);
      expect(stats.activeItems).toBe(1);
      expect(stats.expiredItems).toBe(0); // Devices don't expire
    });
  });
});