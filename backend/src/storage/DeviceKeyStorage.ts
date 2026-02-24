/**
 * In-memory storage for device public keys
 * Implements CRUD operations for device registrations
 */

import { DeviceRegistration, KeyRotationRecord, StorageStats } from './types.js';

export class DeviceKeyStorage {
  private devices: Map<string, DeviceRegistration> = new Map();
  private userDevices: Map<string, Set<string>> = new Map(); // userId -> Set<deviceId>

  /**
   * Store a device registration
   */
  async store(registration: DeviceRegistration): Promise<void> {
    this.devices.set(registration.deviceId, { ...registration });

    // Update user-device mapping if userId is provided
    if (registration.userId) {
      if (!this.userDevices.has(registration.userId)) {
        this.userDevices.set(registration.userId, new Set());
      }
      this.userDevices.get(registration.userId)!.add(registration.deviceId);
    }
  }

  /**
   * Retrieve a device registration by device ID
   */
  async get(deviceId: string): Promise<DeviceRegistration | null> {
    const device = this.devices.get(deviceId);
    return device ? { ...device } : null;
  }

  /**
   * Get all devices for a user
   */
  async getByUserId(userId: string): Promise<DeviceRegistration[]> {
    const deviceIds = this.userDevices.get(userId);
    if (!deviceIds) {
      return [];
    }

    const devices: DeviceRegistration[] = [];
    for (const deviceId of deviceIds) {
      const device = this.devices.get(deviceId);
      if (device) {
        devices.push({ ...device });
      }
    }
    return devices;
  }

  /**
   * Update last used timestamp for a device
   */
  async updateLastUsed(deviceId: string): Promise<boolean> {
    const device = this.devices.get(deviceId);
    if (!device) {
      return false;
    }

    device.lastUsed = new Date();
    return true;
  }

  /**
   * Rotate device key
   */
  async rotateKey(
    deviceId: string,
    newPublicKey: string,
    reason: string = 'User requested'
  ): Promise<boolean> {
    const device = this.devices.get(deviceId);
    if (!device) {
      return false;
    }

    // Create rotation record
    const rotationRecord: KeyRotationRecord = {
      oldKeyFingerprint: this.generateKeyFingerprint(device.publicKey),
      newKeyFingerprint: this.generateKeyFingerprint(newPublicKey),
      rotatedAt: new Date(),
      reason
    };

    // Update device with new key
    device.publicKey = newPublicKey;
    device.lastUsed = new Date();
    device.keyRotationHistory.push(rotationRecord);

    return true;
  }

  /**
   * Deactivate a device
   */
  async deactivate(deviceId: string): Promise<boolean> {
    const device = this.devices.get(deviceId);
    if (!device) {
      return false;
    }

    device.isActive = false;
    return true;
  }

  /**
   * Remove a device registration
   */
  async remove(deviceId: string): Promise<boolean> {
    const device = this.devices.get(deviceId);
    if (!device) {
      return false;
    }

    // Remove from user-device mapping
    if (device.userId) {
      const userDevices = this.userDevices.get(device.userId);
      if (userDevices) {
        userDevices.delete(deviceId);
        if (userDevices.size === 0) {
          this.userDevices.delete(device.userId);
        }
      }
    }

    return this.devices.delete(deviceId);
  }

  /**
   * Check if a device exists and is active
   */
  async exists(deviceId: string): Promise<boolean> {
    const device = this.devices.get(deviceId);
    return device ? device.isActive : false;
  }

  /**
   * Get storage statistics
   */
  async getStats(): Promise<StorageStats> {
    const totalItems = this.devices.size;
    const activeItems = Array.from(this.devices.values()).filter(d => d.isActive).length;

    return {
      totalItems,
      expiredItems: 0, // Device keys don't expire
      activeItems,
      lastCleanup: new Date()
    };
  }

  /**
   * Clear all stored devices (for testing)
   */
  async clear(): Promise<void> {
    this.devices.clear();
    this.userDevices.clear();
  }

  /**
   * Generate a simple fingerprint for a public key
   */
  private generateKeyFingerprint(publicKey: string): string {
    // Simple hash-based fingerprint (in production, use proper crypto hash)
    let hash = 0;
    for (let i = 0; i < publicKey.length; i++) {
      const char = publicKey.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return Math.abs(hash).toString(16);
  }
}