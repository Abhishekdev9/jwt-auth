/**
 * Unit tests for DeviceKeypairManager
 * 
 * Tests cover:
 * - Keypair generation with ECDSA P-256
 * - Secure key storage and non-extractable private keys
 * - Key rotation functionality with proper cleanup
 * - Device ID generation and validation
 * - Error handling and edge cases
 */

import {
  WebCryptoDeviceKeypairManager,
  createDeviceKeypairManager,
  DeviceKeypairUtils,
} from '../DeviceKeypairManager';
import { frontendTestUtils } from '../setupTests';

describe('DeviceKeypairManager', () => {
  let manager: WebCryptoDeviceKeypairManager;

  beforeEach(() => {
    frontendTestUtils.resetMocks();
    frontendTestUtils.mockSuccessfulCrypto();
    manager = new WebCryptoDeviceKeypairManager();
  });

  afterEach(() => {
    manager.clearKeypair();
  });

  describe('Keypair Generation', () => {
    test('should generate a valid ECDSA P-256 keypair', async () => {
      const keypair = await manager.generateKeypair();

      expect(keypair).toBeDefined();
      expect(keypair.publicKey).toBeDefined();
      expect(keypair.privateKey).toBeDefined();
      expect(keypair.deviceId).toBeDefined();
      expect(keypair.createdAt).toBeInstanceOf(Date);

      // Verify the keypair uses correct algorithm
      expect(keypair.publicKey.type).toBe('public');
      expect(keypair.privateKey.type).toBe('private');
      expect(keypair.publicKey.algorithm.name).toBe('ECDSA');
      expect(keypair.privateKey.algorithm.name).toBe('ECDSA');
    });

    test('should generate unique device IDs for each keypair', async () => {
      const keypair1 = await manager.generateKeypair();
      manager.clearKeypair();
      
      const manager2 = new WebCryptoDeviceKeypairManager();
      const keypair2 = await manager2.generateKeypair();

      expect(keypair1.deviceId).not.toBe(keypair2.deviceId);
      expect(DeviceKeypairUtils.isValidDeviceId(keypair1.deviceId)).toBe(true);
      expect(DeviceKeypairUtils.isValidDeviceId(keypair2.deviceId)).toBe(true);

      manager2.clearKeypair();
    });

    test('should store device ID securely in localStorage', async () => {
      const keypair = await manager.generateKeypair();

      expect(localStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_device_id',
        keypair.deviceId
      );
    });

    test('should handle crypto API failures gracefully', async () => {
      frontendTestUtils.mockFailedCrypto();

      await expect(manager.generateKeypair()).rejects.toThrow(
        'Failed to generate device keypair'
      );
    });
  });

  describe('Key Access and Validation', () => {
    test('should return the current public key', async () => {
      const keypair = await manager.generateKeypair();
      const publicKey = await manager.getPublicKey();

      expect(publicKey).toBe(keypair.publicKey);
      expect(DeviceKeypairUtils.isValidDeviceKey(publicKey, 'public')).toBe(true);
    });

    test('should return the current device ID', async () => {
      const keypair = await manager.generateKeypair();
      const deviceId = manager.getDeviceId();

      expect(deviceId).toBe(keypair.deviceId);
      expect(DeviceKeypairUtils.isValidDeviceId(deviceId!)).toBe(true);
    });

    test('should throw error when accessing public key without keypair', async () => {
      await expect(manager.getPublicKey()).rejects.toThrow(
        'No keypair available. Generate a keypair first.'
      );
    });

    test('should return null device ID when no keypair exists', () => {
      const deviceId = manager.getDeviceId();
      expect(deviceId).toBeNull();
    });

    test('should validate keypair availability correctly', async () => {
      expect(manager.isKeypairValid()).toBe(false);

      await manager.generateKeypair();
      expect(manager.isKeypairValid()).toBe(true);

      manager.clearKeypair();
      expect(manager.isKeypairValid()).toBe(false);
    });
  });

  describe('Data Signing', () => {
    test('should sign data using the private key', async () => {
      await manager.generateKeypair();
      const testData = new TextEncoder().encode('test data to sign').buffer;

      const signature = await manager.signData(testData);

      expect(signature).toBeInstanceOf(ArrayBuffer);
      expect(signature.byteLength).toBe(64); // ECDSA P-256 signature length
      expect(crypto.subtle.sign).toHaveBeenCalledWith(
        { name: 'ECDSA', hash: 'SHA-256' },
        expect.any(Object), // private key
        testData
      );
    });

    test('should throw error when signing without keypair', async () => {
      const testData = new TextEncoder().encode('test data').buffer;

      await expect(manager.signData(testData)).rejects.toThrow(
        'No keypair available. Generate a keypair first.'
      );
    });

    test('should handle signing failures gracefully', async () => {
      await manager.generateKeypair();
      
      // Mock signing failure
      (crypto.subtle.sign as jest.Mock).mockRejectedValueOnce(new Error('Signing failed'));
      
      const testData = new TextEncoder().encode('test data').buffer;
      await expect(manager.signData(testData)).rejects.toThrow('Failed to sign data');
    });
  });

  describe('Key Rotation', () => {
    test('should rotate keypair and generate new device ID', async () => {
      const originalKeypair = await manager.generateKeypair();
      const originalDeviceId = originalKeypair.deviceId;

      const newKeypair = await manager.rotateKeypair('Security update');

      expect(newKeypair.deviceId).not.toBe(originalDeviceId);
      expect(manager.getDeviceId()).toBe(newKeypair.deviceId);
      expect(DeviceKeypairUtils.isValidDeviceId(newKeypair.deviceId)).toBe(true);
    });

    test('should record rotation history', async () => {
      await manager.generateKeypair();
      await manager.rotateKeypair('Manual rotation');

      const history = manager.getKeyRotationHistory();
      expect(history).toHaveLength(1);
      expect(history[0]?.reason).toBe('Manual rotation');
      expect(history[0]?.rotatedAt).toBeInstanceOf(Date);
      expect(history[0]?.oldKeyFingerprint).toBeDefined();
      expect(history[0]?.newKeyFingerprint).toBeDefined();
    });

    test('should use default reason when none provided', async () => {
      await manager.generateKeypair();
      await manager.rotateKeypair();

      const history = manager.getKeyRotationHistory();
      expect(history[0]?.reason).toBe('Manual rotation');
    });

    test('should handle rotation from no existing keypair', async () => {
      const newKeypair = await manager.rotateKeypair('Initial generation');

      expect(newKeypair).toBeDefined();
      expect(manager.isKeypairValid()).toBe(true);

      const history = manager.getKeyRotationHistory();
      expect(history[0]?.oldKeyFingerprint).toBe('none');
    });

    test('should store rotation history in localStorage', async () => {
      await manager.generateKeypair();
      await manager.rotateKeypair('Test rotation');

      expect(localStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_rotation_history',
        expect.stringContaining('Test rotation')
      );
    });
  });

  describe('Keypair Cleanup', () => {
    test('should clear keypair from memory', async () => {
      await manager.generateKeypair();
      expect(manager.isKeypairValid()).toBe(true);

      manager.clearKeypair();
      expect(manager.isKeypairValid()).toBe(false);
      expect(manager.getDeviceId()).toBeNull();
    });

    test('should clear data from localStorage', async () => {
      await manager.generateKeypair();
      await manager.rotateKeypair('Test');

      manager.clearKeypair();

      expect(localStorage.removeItem).toHaveBeenCalledWith('jwt_auth_device_id');
      expect(localStorage.removeItem).toHaveBeenCalledWith('jwt_auth_rotation_history');
    });

    test('should clear rotation history', async () => {
      await manager.generateKeypair();
      await manager.rotateKeypair('Test');
      expect(manager.getKeyRotationHistory()).toHaveLength(1);

      manager.clearKeypair();
      expect(manager.getKeyRotationHistory()).toHaveLength(0);
    });

    test('should handle localStorage errors during cleanup gracefully', async () => {
      await manager.generateKeypair();
      
      // Mock localStorage error
      (localStorage.removeItem as jest.Mock).mockImplementationOnce(() => {
        throw new Error('Storage error');
      });

      // Should not throw error
      expect(() => manager.clearKeypair()).not.toThrow();
      expect(manager.isKeypairValid()).toBe(false);
    });
  });

  describe('Storage Integration', () => {
    test('should handle localStorage unavailable gracefully', async () => {
      // Mock localStorage failure
      (localStorage.setItem as jest.Mock).mockImplementationOnce(() => {
        throw new Error('Storage unavailable');
      });

      // Should still generate keypair successfully
      const keypair = await manager.generateKeypair();
      expect(keypair).toBeDefined();
      expect(manager.isKeypairValid()).toBe(true);
    });

    test('should handle corrupted rotation history gracefully', () => {
      // Mock corrupted JSON in localStorage
      (localStorage.getItem as jest.Mock).mockReturnValueOnce('invalid json');

      const newManager = new WebCryptoDeviceKeypairManager();
      expect(newManager.getKeyRotationHistory()).toHaveLength(0);
    });
  });
});

describe('DeviceKeypairUtils', () => {
  describe('Device ID Validation', () => {
    test('should validate correct UUID format', () => {
      const validIds = [
        '123e4567-e89b-12d3-a456-426614174000',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
      ];

      validIds.forEach(id => {
        expect(DeviceKeypairUtils.isValidDeviceId(id)).toBe(true);
      });
    });

    test('should reject invalid device ID formats', () => {
      const invalidIds = [
        'not-a-uuid',
        '123e4567-e89b-12d3-a456', // too short
        '123e4567-e89b-12d3-a456-426614174000-extra', // too long
        '123e4567_e89b_12d3_a456_426614174000', // wrong separators
        '', // empty
        'GGGGGGGG-GGGG-GGGG-GGGG-GGGGGGGGGGGG', // invalid hex
      ];

      invalidIds.forEach(id => {
        expect(DeviceKeypairUtils.isValidDeviceId(id)).toBe(false);
      });
    });
  });

  describe('Key Validation', () => {
    test('should validate correct public key properties', () => {
      const mockPublicKey = {
        type: 'public',
        algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
        extractable: true,
        usages: ['verify']
      } as unknown as CryptoKey;

      expect(DeviceKeypairUtils.isValidDeviceKey(mockPublicKey, 'public')).toBe(true);
    });

    test('should validate correct private key properties', () => {
      const mockPrivateKey = {
        type: 'private',
        algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
        extractable: false,
        usages: ['sign']
      } as unknown as CryptoKey;

      expect(DeviceKeypairUtils.isValidDeviceKey(mockPrivateKey, 'private')).toBe(true);
    });

    test('should reject keys with wrong type', () => {
      const mockKey = {
        type: 'private',
        algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
        extractable: false,
        usages: ['sign']
      } as unknown as CryptoKey;

      expect(DeviceKeypairUtils.isValidDeviceKey(mockKey, 'public')).toBe(false);
    });

    test('should reject keys with wrong algorithm', () => {
      const mockKey = {
        type: 'public',
        algorithm: { name: 'RSA-PSS', namedCurve: 'P-256' },
        extractable: true,
        usages: ['verify']
      } as unknown as CryptoKey;

      expect(DeviceKeypairUtils.isValidDeviceKey(mockKey, 'public')).toBe(false);
    });

    test('should reject keys with wrong curve', () => {
      const mockKey = {
        type: 'public',
        algorithm: { name: 'ECDSA', namedCurve: 'P-384' },
        extractable: true,
        usages: ['verify']
      } as unknown as CryptoKey;

      expect(DeviceKeypairUtils.isValidDeviceKey(mockKey, 'public')).toBe(false);
    });
  });

  describe('Base64URL Conversion', () => {
    test('should convert ArrayBuffer to base64url correctly', () => {
      const testData = new TextEncoder().encode('Hello, World!');
      const base64url = DeviceKeypairUtils.arrayBufferToBase64Url(testData.buffer);

      expect(base64url).toBe('SGVsbG8sIFdvcmxkIQ');
      expect(base64url).not.toContain('+');
      expect(base64url).not.toContain('/');
      expect(base64url).not.toContain('=');
    });

    test('should convert base64url back to ArrayBuffer correctly', () => {
      const originalText = 'Hello, World!';
      const originalBuffer = new TextEncoder().encode(originalText).buffer;
      const base64url = DeviceKeypairUtils.arrayBufferToBase64Url(originalBuffer);
      const convertedBuffer = DeviceKeypairUtils.base64UrlToArrayBuffer(base64url);
      const convertedText = new TextDecoder().decode(convertedBuffer);

      expect(convertedText).toBe(originalText);
    });

    test('should handle empty ArrayBuffer', () => {
      const emptyBuffer = new ArrayBuffer(0);
      const base64url = DeviceKeypairUtils.arrayBufferToBase64Url(emptyBuffer);
      const convertedBuffer = DeviceKeypairUtils.base64UrlToArrayBuffer(base64url);

      expect(base64url).toBe('');
      expect(convertedBuffer.byteLength).toBe(0);
    });

    test('should handle binary data correctly', () => {
      const binaryData = new Uint8Array([0, 1, 2, 3, 255, 254, 253, 252]);
      const base64url = DeviceKeypairUtils.arrayBufferToBase64Url(binaryData.buffer);
      const convertedBuffer = DeviceKeypairUtils.base64UrlToArrayBuffer(base64url);
      const convertedArray = new Uint8Array(convertedBuffer);

      expect(Array.from(convertedArray)).toEqual(Array.from(binaryData));
    });
  });
});

describe('Factory Function', () => {
  test('should create DeviceKeypairManager instance', () => {
    const manager = createDeviceKeypairManager();
    expect(manager).toBeInstanceOf(WebCryptoDeviceKeypairManager);
    expect(manager.isKeypairValid()).toBe(false);
  });
});

describe('Edge Cases and Error Handling', () => {
  let manager: WebCryptoDeviceKeypairManager;

  beforeEach(() => {
    frontendTestUtils.resetMocks();
    manager = new WebCryptoDeviceKeypairManager();
  });

  afterEach(() => {
    manager.clearKeypair();
  });

  test('should handle crypto.randomUUID unavailable', async () => {
    // Mock crypto.randomUUID to be undefined
    const originalRandomUUID = crypto.randomUUID;
    delete (crypto as any).randomUUID;

    frontendTestUtils.mockSuccessfulCrypto();
    const keypair = await manager.generateKeypair();

    expect(keypair.deviceId).toBeDefined();
    expect(DeviceKeypairUtils.isValidDeviceId(keypair.deviceId)).toBe(true);

    // Restore original function
    crypto.randomUUID = originalRandomUUID;
  });

  test('should handle key export failure during fingerprinting', async () => {
    frontendTestUtils.mockSuccessfulCrypto();
    
    // Mock exportKey to fail
    (crypto.subtle.exportKey as jest.Mock).mockRejectedValue(new Error('Export failed'));

    await manager.generateKeypair();
    await manager.rotateKeypair('Test rotation');

    const history = manager.getKeyRotationHistory();
    expect(history[0]?.oldKeyFingerprint).toMatch(/^fallback-\d+-[a-z0-9]+$/);
    expect(history[0]?.newKeyFingerprint).toMatch(/^fallback-\d+-[a-z0-9]+$/);
  });

  test('should maintain rotation history across multiple rotations', async () => {
    frontendTestUtils.mockSuccessfulCrypto();

    await manager.generateKeypair();
    await manager.rotateKeypair('First rotation');
    await manager.rotateKeypair('Second rotation');
    await manager.rotateKeypair('Third rotation');

    const history = manager.getKeyRotationHistory();
    expect(history).toHaveLength(3);
    expect(history[0]?.reason).toBe('First rotation');
    expect(history[1]?.reason).toBe('Second rotation');
    expect(history[2]?.reason).toBe('Third rotation');

    // Verify chronological order
    expect(history[0]?.rotatedAt.getTime()).toBeLessThanOrEqual(history[1]?.rotatedAt.getTime() || 0);
    expect(history[1]?.rotatedAt.getTime()).toBeLessThanOrEqual(history[2]?.rotatedAt.getTime() || 0);
  });
});