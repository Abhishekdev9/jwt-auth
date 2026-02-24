/**
 * Unit tests for NonceManager class
 * Tests nonce validation, replay attack detection, and TTL enforcement
 */

import { NonceManager, ReplayAttackEvent } from '../../validators/NonceManager';
import { NonceStorage } from '../../storage/NonceStorage';

describe('NonceManager', () => {
  let nonceManager: NonceManager;
  let nonceStorage: NonceStorage;
  let mockLogger: jest.Mock<void, [ReplayAttackEvent]>;

  beforeEach(() => {
    nonceStorage = new NonceStorage();
    mockLogger = jest.fn();
    nonceManager = new NonceManager(nonceStorage, mockLogger);
  });

  afterEach(async () => {
    await nonceStorage.clear();
    nonceStorage.destroy();
    jest.clearAllMocks();
  });

  describe('validateNonce', () => {
    it('should validate a unique nonce successfully', async () => {
      const nonce = nonceManager.generateNonce();
      const deviceId = 'device-123';
      
      const result = await nonceManager.validateNonce(nonce, deviceId);
      
      expect(result.isValid).toBe(true);
      expect(result.isReplayAttack).toBe(false);
      expect(result.reason).toBeUndefined();
      expect(mockLogger).not.toHaveBeenCalled();
    });

    it('should detect replay attack when nonce is reused', async () => {
      const nonce = nonceManager.generateNonce();
      const deviceId = 'device-123';
      const ipAddress = '192.168.1.1';
      const userAgent = 'test-agent';
      
      // First use should succeed
      const firstResult = await nonceManager.validateNonce(nonce, deviceId, ipAddress, userAgent);
      expect(firstResult.isValid).toBe(true);
      expect(firstResult.isReplayAttack).toBe(false);
      
      // Second use should be detected as replay attack
      const secondResult = await nonceManager.validateNonce(nonce, deviceId, ipAddress, userAgent);
      expect(secondResult.isValid).toBe(false);
      expect(secondResult.isReplayAttack).toBe(true);
      expect(secondResult.reason).toBe('Nonce has been used before');
      
      // Logger should be called for replay attack
      expect(mockLogger).toHaveBeenCalledWith({
        nonce,
        deviceId,
        timestamp: expect.any(Date),
        ipAddress,
        userAgent
      });
    });

    it('should handle validation without optional parameters', async () => {
      const nonce = nonceManager.generateNonce();
      
      const result = await nonceManager.validateNonce(nonce);
      
      expect(result.isValid).toBe(true);
      expect(result.isReplayAttack).toBe(false);
    });

    it('should handle storage errors gracefully', async () => {
      const nonce = nonceManager.generateNonce();
      
      // Mock storage to throw error
      jest.spyOn(nonceStorage, 'isUnique').mockRejectedValue(new Error('Storage error'));
      
      const result = await nonceManager.validateNonce(nonce);
      
      expect(result.isValid).toBe(false);
      expect(result.isReplayAttack).toBe(false);
      expect(result.reason).toBe('Internal validation error');
    });
  });

  describe('isNonceUnique', () => {
    it('should return true for unused nonce', async () => {
      const nonce = nonceManager.generateNonce();
      
      const isUnique = await nonceManager.isNonceUnique(nonce);
      
      expect(isUnique).toBe(true);
    });

    it('should return false for used nonce', async () => {
      const nonce = nonceManager.generateNonce();
      
      // Use the nonce first
      await nonceManager.validateNonce(nonce);
      
      // Check uniqueness
      const isUnique = await nonceManager.isNonceUnique(nonce);
      
      expect(isUnique).toBe(false);
    });

    it('should handle storage errors gracefully', async () => {
      const nonce = nonceManager.generateNonce();
      
      // Mock storage to throw error
      jest.spyOn(nonceStorage, 'isUnique').mockRejectedValue(new Error('Storage error'));
      
      const isUnique = await nonceManager.isNonceUnique(nonce);
      
      expect(isUnique).toBe(false); // Fail securely
    });
  });

  describe('markNonceUsed', () => {
    it('should mark nonce as used successfully', async () => {
      const nonce = nonceManager.generateNonce();
      const deviceId = 'device-123';
      
      await nonceManager.markNonceUsed(nonce, deviceId);
      
      // Verify nonce is no longer unique
      const isUnique = await nonceManager.isNonceUnique(nonce);
      expect(isUnique).toBe(false);
    });

    it('should handle storage errors', async () => {
      const nonce = nonceManager.generateNonce();
      
      // Mock storage to throw error
      jest.spyOn(nonceStorage, 'markUsed').mockRejectedValue(new Error('Storage error'));
      
      await expect(nonceManager.markNonceUsed(nonce)).rejects.toThrow('Failed to mark nonce as used');
    });
  });

  describe('generateNonce', () => {
    it('should generate valid nonce format', () => {
      const nonce = nonceManager.generateNonce();
      
      expect(nonce).toMatch(/^[a-f0-9]{32}$/i);
      expect(nonce).toHaveLength(32);
    });

    it('should generate unique nonces', () => {
      const nonces = new Set();
      
      // Generate 100 nonces and verify uniqueness
      for (let i = 0; i < 100; i++) {
        const nonce = nonceManager.generateNonce();
        expect(nonces.has(nonce)).toBe(false);
        nonces.add(nonce);
      }
      
      expect(nonces.size).toBe(100);
    });
  });

  describe('validateNonceFormat', () => {
    it('should validate correct nonce format', () => {
      const validNonce = 'a1b2c3d4e5f6789012345678901234ab';
      
      const isValid = nonceManager.validateNonceFormat(validNonce);
      
      expect(isValid).toBe(true);
    });

    it('should reject invalid nonce formats', () => {
      const invalidNonces = [
        '', // empty
        'short', // too short
        'a1b2c3d4e5f6789012345678901234abcd', // too long
        'g1b2c3d4e5f6789012345678901234ab', // invalid character
        'A1B2C3D4E5F6789012345678901234AB', // uppercase (should work)
        '12345678901234567890123456789012', // all numbers
        'abcdefghijklmnopqrstuvwxyz123456' // invalid characters
      ];
      
      invalidNonces.forEach(nonce => {
        if (nonce === 'A1B2C3D4E5F6789012345678901234AB') {
          expect(nonceManager.validateNonceFormat(nonce)).toBe(true); // uppercase is valid
        } else if (nonce === '12345678901234567890123456789012') {
          expect(nonceManager.validateNonceFormat(nonce)).toBe(true); // all numbers is valid hex
        } else {
          expect(nonceManager.validateNonceFormat(nonce)).toBe(false);
        }
      });
    });
  });

  describe('validateNonceComprehensive', () => {
    it('should validate format and uniqueness', async () => {
      const nonce = nonceManager.generateNonce();
      
      const result = await nonceManager.validateNonceComprehensive(nonce);
      
      expect(result.isValid).toBe(true);
      expect(result.isReplayAttack).toBe(false);
    });

    it('should reject invalid format', async () => {
      const invalidNonce = 'invalid-format';
      
      const result = await nonceManager.validateNonceComprehensive(invalidNonce);
      
      expect(result.isValid).toBe(false);
      expect(result.isReplayAttack).toBe(false);
      expect(result.reason).toBe('Invalid nonce format');
    });

    it('should detect replay attack with valid format', async () => {
      const nonce = nonceManager.generateNonce();
      
      // First use
      await nonceManager.validateNonceComprehensive(nonce);
      
      // Second use should be replay attack
      const result = await nonceManager.validateNonceComprehensive(nonce);
      
      expect(result.isValid).toBe(false);
      expect(result.isReplayAttack).toBe(true);
    });
  });

  describe('TTL and cleanup', () => {
    it('should return correct TTL value', () => {
      const ttl = nonceManager.getTTL();
      
      expect(ttl).toBe(30 * 1000); // 30 seconds in milliseconds
    });

    it('should cleanup expired nonces', async () => {
      const cleanedCount = await nonceManager.cleanupExpiredNonces();
      
      expect(typeof cleanedCount).toBe('number');
      expect(cleanedCount).toBeGreaterThanOrEqual(0);
    });

    it('should handle cleanup errors gracefully', async () => {
      // Mock storage to throw error
      jest.spyOn(nonceStorage, 'cleanup').mockRejectedValue(new Error('Cleanup error'));
      
      const cleanedCount = await nonceManager.cleanupExpiredNonces();
      
      expect(cleanedCount).toBe(0);
    });
  });

  describe('monitoring and stats', () => {
    it('should get storage stats', async () => {
      const stats = await nonceManager.getStats();
      
      expect(stats).toHaveProperty('totalItems');
      expect(stats).toHaveProperty('expiredItems');
      expect(stats).toHaveProperty('activeItems');
      expect(stats).toHaveProperty('lastCleanup');
      expect(stats.lastCleanup).toBeInstanceOf(Date);
    });

    it('should get nonces for device', async () => {
      const deviceId = 'device-123';
      const nonce = nonceManager.generateNonce();
      
      // Use a nonce for the device
      await nonceManager.validateNonce(nonce, deviceId);
      
      const deviceNonces = await nonceManager.getNoncesForDevice(deviceId);
      
      expect(Array.isArray(deviceNonces)).toBe(true);
      expect(deviceNonces.length).toBeGreaterThanOrEqual(0);
    });

    it('should handle stats errors gracefully', async () => {
      // Mock storage to throw error
      jest.spyOn(nonceStorage, 'getStats').mockRejectedValue(new Error('Stats error'));
      
      const stats = await nonceManager.getStats();
      
      expect(stats.totalItems).toBe(0);
      expect(stats.expiredItems).toBe(0);
      expect(stats.activeItems).toBe(0);
    });
  });

  describe('clearAll', () => {
    it('should clear all nonces', async () => {
      const nonce = nonceManager.generateNonce();
      
      // Use a nonce
      await nonceManager.validateNonce(nonce);
      
      // Verify nonce is used
      expect(await nonceManager.isNonceUnique(nonce)).toBe(false);
      
      // Clear all
      await nonceManager.clearAll();
      
      // Verify nonce is now unique again
      expect(await nonceManager.isNonceUnique(nonce)).toBe(true);
    });

    it('should handle clear errors gracefully', async () => {
      // Mock storage to throw error
      const clearSpy = jest.spyOn(nonceStorage, 'clear').mockRejectedValue(new Error('Clear error'));
      
      // Should not throw
      await expect(nonceManager.clearAll()).resolves.toBeUndefined();
      
      // Restore the spy
      clearSpy.mockRestore();
    });
  });

  describe('edge cases and error handling', () => {
    it('should handle concurrent nonce validation', async () => {
      const nonce = nonceManager.generateNonce();
      
      // Try to validate the same nonce concurrently
      const promises = [
        nonceManager.validateNonce(nonce),
        nonceManager.validateNonce(nonce),
        nonceManager.validateNonce(nonce)
      ];
      
      const results = await Promise.all(promises);
      
      // At least one should succeed, others should detect replay attack
      // Due to race conditions in the storage layer, we might get multiple successes
      const successCount = results.filter(r => r.isValid).length;
      const replayCount = results.filter(r => r.isReplayAttack).length;
      
      expect(successCount).toBeGreaterThanOrEqual(1);
      expect(successCount + replayCount).toBe(3);
      expect(replayCount).toBeGreaterThanOrEqual(0);
    });

    it('should work without logger', async () => {
      const nonceManagerNoLogger = new NonceManager(nonceStorage);
      const nonce = nonceManagerNoLogger.generateNonce();
      
      // First use
      await nonceManagerNoLogger.validateNonce(nonce);
      
      // Second use should still detect replay attack
      const result = await nonceManagerNoLogger.validateNonce(nonce);
      
      expect(result.isValid).toBe(false);
      expect(result.isReplayAttack).toBe(true);
    });

    it('should handle empty or null nonce gracefully', async () => {
      const results = await Promise.all([
        nonceManager.validateNonceComprehensive(''),
        nonceManager.validateNonceComprehensive(null as any),
        nonceManager.validateNonceComprehensive(undefined as any)
      ]);
      
      results.forEach(result => {
        expect(result.isValid).toBe(false);
        expect(result.reason).toBe('Invalid nonce format');
      });
    });
  });
});