/**
 * Unit tests for SignatureVerifier
 */

import { WebCryptoSignatureVerifier, SignatureVerifierUtils } from '../../validators/SignatureVerifier';
import { DeviceKeyStorage } from '../../storage/DeviceKeyStorage';
import { DeviceRegistration } from '../../storage/types';
import { webcrypto } from 'crypto';

describe('SignatureVerifier', () => {
  let verifier: WebCryptoSignatureVerifier;
  let storage: DeviceKeyStorage;
  let testDeviceId: string;
  let testKeypair: any; // CryptoKeyPair type not available in test environment
  let testPublicKeyPEM: string;

  beforeEach(async () => {
    storage = new DeviceKeyStorage();
    verifier = new WebCryptoSignatureVerifier(storage);
    testDeviceId = 'test-device-123';

    // Generate a real keypair for testing
    testKeypair = await webcrypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256',
      },
      true, // Extractable for testing
      ['sign', 'verify']
    );

    // Export public key to PEM format
    const publicKeyBuffer = await webcrypto.subtle.exportKey('spki', testKeypair.publicKey);
    const publicKeyBase64 = Buffer.from(publicKeyBuffer).toString('base64');
    testPublicKeyPEM = `-----BEGIN PUBLIC KEY-----\n${publicKeyBase64}\n-----END PUBLIC KEY-----`;

    // Store the device registration
    const deviceRegistration: DeviceRegistration = {
      deviceId: testDeviceId,
      publicKey: testPublicKeyPEM,
      userId: 'test-user',
      registeredAt: new Date(),
      lastUsed: new Date(),
      isActive: true,
      keyRotationHistory: []
    };

    await storage.store(deviceRegistration);
  });

  afterEach(async () => {
    await storage.clear();
    verifier.clearCache();
  });

  describe('Public Key Management', () => {
    it('should retrieve and import device public key', async () => {
      const publicKey = await verifier.getDevicePublicKey(testDeviceId);
      
      expect(publicKey).toBeDefined();
      expect(publicKey.type).toBe('public');
      expect(publicKey.algorithm.name).toBe('ECDSA');
    });

    it('should cache imported public keys', async () => {
      // First call should import and cache
      const publicKey1 = await verifier.getDevicePublicKey(testDeviceId);
      
      // Second call should use cache
      const publicKey2 = await verifier.getDevicePublicKey(testDeviceId);
      
      expect(publicKey1).toBe(publicKey2); // Same object reference from cache
      
      const cacheStats = verifier.getCacheStats();
      expect(cacheStats.size).toBe(1);
      expect(cacheStats.keys).toContain(testDeviceId);
    });

    it('should throw error for non-existent device', async () => {
      await expect(verifier.getDevicePublicKey('non-existent-device'))
        .rejects.toThrow('Device not found: non-existent-device');
    });

    it('should throw error for inactive device', async () => {
      // Deactivate the device
      await storage.deactivate(testDeviceId);
      
      await expect(verifier.getDevicePublicKey(testDeviceId))
        .rejects.toThrow('Device is inactive: test-device-123');
    });

    it('should update last used timestamp when retrieving key', async () => {
      const beforeTime = new Date();
      await verifier.getDevicePublicKey(testDeviceId);
      
      const device = await storage.get(testDeviceId);
      expect(device!.lastUsed.getTime()).toBeGreaterThanOrEqual(beforeTime.getTime());
    });
  });

  describe('PEM Key Import', () => {
    it('should import valid PEM public key', async () => {
      const publicKey = await verifier.importPublicKeyFromPEM(testPublicKeyPEM);
      
      expect(publicKey).toBeDefined();
      expect(publicKey.type).toBe('public');
      expect(publicKey.algorithm.name).toBe('ECDSA');
    });

    it('should handle PEM with different formatting', async () => {
      // Test with extra whitespace and different line breaks
      const formattedPEM = `-----BEGIN PUBLIC KEY-----
      ${Buffer.from(await webcrypto.subtle.exportKey('spki', testKeypair.publicKey)).toString('base64')}
      -----END PUBLIC KEY-----`;
      
      const publicKey = await verifier.importPublicKeyFromPEM(formattedPEM);
      expect(publicKey).toBeDefined();
    });

    it('should throw error for invalid PEM format', async () => {
      const invalidPEM = 'invalid-pem-data';
      
      await expect(verifier.importPublicKeyFromPEM(invalidPEM))
        .rejects.toThrow('Failed to import public key from PEM');
    });

    it('should throw error for malformed base64', async () => {
      const malformedPEM = `-----BEGIN PUBLIC KEY-----
invalid-base64-data!!!
-----END PUBLIC KEY-----`;
      
      await expect(verifier.importPublicKeyFromPEM(malformedPEM))
        .rejects.toThrow('Failed to import public key from PEM');
    });
  });

  describe('Signature Verification', () => {
    let testSignature: string;
    let testData: ArrayBuffer;

    beforeEach(async () => {
      // Create test data and signature
      testData = new TextEncoder().encode('test data to sign').buffer;
      const signatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        testData
      );
      
      // Convert to base64url
      const bytes = new Uint8Array(signatureBuffer);
      const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      testSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
    });

    it('should verify valid signature with public key', async () => {
      const publicKey = await verifier.getDevicePublicKey(testDeviceId);
      const isValid = await verifier.verifySignatureWithKey(testSignature, testData, publicKey);
      
      expect(isValid).toBe(true);
    });

    it('should reject invalid signature', async () => {
      const publicKey = await verifier.getDevicePublicKey(testDeviceId);
      const invalidSignature = 'invalid-signature-data';
      
      const isValid = await verifier.verifySignatureWithKey(invalidSignature, testData, publicKey);
      expect(isValid).toBe(false);
    });

    it('should reject signature with wrong data', async () => {
      const publicKey = await verifier.getDevicePublicKey(testDeviceId);
      const wrongData = new TextEncoder().encode('different data').buffer;
      
      const isValid = await verifier.verifySignatureWithKey(testSignature, wrongData, publicKey);
      expect(isValid).toBe(false);
    });

    it('should handle malformed base64url signature gracefully', async () => {
      const publicKey = await verifier.getDevicePublicKey(testDeviceId);
      const malformedSignature = 'not-valid-base64url!!!';
      
      const isValid = await verifier.verifySignatureWithKey(malformedSignature, testData, publicKey);
      expect(isValid).toBe(false);
    });
  });

  describe('Device Signature Verification', () => {
    let deviceSignatureData: any;
    let deviceSignature: string;

    beforeEach(async () => {
      deviceSignatureData = {
        challenge: 'a'.repeat(64),
        timestamp: Date.now(),
        nonce: 'b'.repeat(64)
      };

      // Create signature using the same format as frontend
      const signatureData = `${deviceSignatureData.challenge}${deviceSignatureData.timestamp}${deviceSignatureData.nonce}`;
      const dataBuffer = new TextEncoder().encode(signatureData).buffer;
      
      const signatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        dataBuffer
      );
      
      // Convert to base64url
      const bytes = new Uint8Array(signatureBuffer);
      const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      deviceSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
    });

    it('should verify valid device signature', async () => {
      const isValid = await verifier.verifyDeviceSignature(
        deviceSignature,
        deviceSignatureData,
        testDeviceId
      );
      
      expect(isValid).toBe(true);
    });

    it('should reject device signature with wrong challenge', async () => {
      const wrongData = {
        ...deviceSignatureData,
        challenge: 'c'.repeat(64) // Different challenge
      };
      
      const isValid = await verifier.verifyDeviceSignature(
        deviceSignature,
        wrongData,
        testDeviceId
      );
      
      expect(isValid).toBe(false);
    });

    it('should reject device signature with wrong timestamp', async () => {
      const wrongData = {
        ...deviceSignatureData,
        timestamp: deviceSignatureData.timestamp + 1000 // Different timestamp
      };
      
      const isValid = await verifier.verifyDeviceSignature(
        deviceSignature,
        wrongData,
        testDeviceId
      );
      
      expect(isValid).toBe(false);
    });

    it('should reject device signature with wrong nonce', async () => {
      const wrongData = {
        ...deviceSignatureData,
        nonce: 'c'.repeat(64) // Different nonce
      };
      
      const isValid = await verifier.verifyDeviceSignature(
        deviceSignature,
        wrongData,
        testDeviceId
      );
      
      expect(isValid).toBe(false);
    });

    it('should handle non-existent device gracefully', async () => {
      const isValid = await verifier.verifyDeviceSignature(
        deviceSignature,
        deviceSignatureData,
        'non-existent-device'
      );
      
      expect(isValid).toBe(false);
    });
  });

  describe('Payload Signature Verification', () => {
    let testPayload: any;
    let payloadSignature: string;

    beforeEach(async () => {
      testPayload = { message: 'test', value: 123 };
      
      // Serialize payload using the same method as frontend
      const payloadString = JSON.stringify(testPayload, Object.keys(testPayload).sort());
      const payloadBuffer = new TextEncoder().encode(payloadString).buffer;
      
      const signatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        payloadBuffer
      );
      
      // Convert to base64url
      const bytes = new Uint8Array(signatureBuffer);
      const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      payloadSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
    });

    it('should verify valid payload signature', async () => {
      const isValid = await verifier.verifyPayloadSignature(
        payloadSignature,
        testPayload,
        testDeviceId
      );
      
      expect(isValid).toBe(true);
    });

    it('should reject payload signature with different payload', async () => {
      const differentPayload = { message: 'different', value: 456 };
      
      const isValid = await verifier.verifyPayloadSignature(
        payloadSignature,
        differentPayload,
        testDeviceId
      );
      
      expect(isValid).toBe(false);
    });

    it('should handle string payload', async () => {
      const stringPayload = 'test string payload';
      const payloadBuffer = new TextEncoder().encode(stringPayload).buffer;
      
      const signatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        payloadBuffer
      );
      
      const bytes = new Uint8Array(signatureBuffer);
      const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      const stringSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
      
      const isValid = await verifier.verifyPayloadSignature(
        stringSignature,
        stringPayload,
        testDeviceId
      );
      
      expect(isValid).toBe(true);
    });

    it('should handle null payload', async () => {
      const nullPayload = null;
      const payloadBuffer = new TextEncoder().encode('').buffer; // Empty string for null
      
      const signatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        payloadBuffer
      );
      
      const bytes = new Uint8Array(signatureBuffer);
      const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      const nullSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
      
      const isValid = await verifier.verifyPayloadSignature(
        nullSignature,
        nullPayload,
        testDeviceId
      );
      
      expect(isValid).toBe(true);
    });

    it('should handle non-existent device gracefully', async () => {
      const isValid = await verifier.verifyPayloadSignature(
        payloadSignature,
        testPayload,
        'non-existent-device'
      );
      
      expect(isValid).toBe(false);
    });
  });

  describe('Complete Request Signature Verification', () => {
    let deviceSignature: string;
    let payloadSignature: string;
    let deviceSignatureData: any;
    let testPayload: any;

    beforeEach(async () => {
      // Setup device signature data
      deviceSignatureData = {
        challenge: 'a'.repeat(64),
        timestamp: Date.now(),
        nonce: 'b'.repeat(64)
      };

      // Create device signature
      const signatureData = `${deviceSignatureData.challenge}${deviceSignatureData.timestamp}${deviceSignatureData.nonce}`;
      const dataBuffer = new TextEncoder().encode(signatureData).buffer;
      
      const deviceSignatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        dataBuffer
      );
      
      let bytes = new Uint8Array(deviceSignatureBuffer);
      let binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      deviceSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');

      // Setup payload and signature
      testPayload = { message: 'test', value: 123 };
      const payloadString = JSON.stringify(testPayload, Object.keys(testPayload).sort());
      const payloadBuffer = new TextEncoder().encode(payloadString).buffer;
      
      const payloadSignatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        payloadBuffer
      );
      
      bytes = new Uint8Array(payloadSignatureBuffer);
      binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      payloadSignature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
    });

    it('should verify complete request with valid signatures', async () => {
      const result = await verifier.verifyRequestSignatures(
        deviceSignature,
        payloadSignature,
        deviceSignatureData,
        testPayload,
        testDeviceId
      );
      
      expect(result.isValid).toBe(true);
      expect(result.deviceId).toBe(testDeviceId);
      expect(result.error).toBeUndefined();
    });

    it('should reject request with invalid device signature', async () => {
      const result = await verifier.verifyRequestSignatures(
        'invalid-device-signature',
        payloadSignature,
        deviceSignatureData,
        testPayload,
        testDeviceId
      );
      
      expect(result.isValid).toBe(false);
      expect(result.deviceId).toBe(testDeviceId);
      expect(result.error).toBe('Device signature verification failed');
    });

    it('should reject request with invalid payload signature', async () => {
      const result = await verifier.verifyRequestSignatures(
        deviceSignature,
        'invalid-payload-signature',
        deviceSignatureData,
        testPayload,
        testDeviceId
      );
      
      expect(result.isValid).toBe(false);
      expect(result.deviceId).toBe(testDeviceId);
      expect(result.error).toBe('Payload signature verification failed');
    });

    it('should handle non-existent device', async () => {
      const result = await verifier.verifyRequestSignatures(
        deviceSignature,
        payloadSignature,
        deviceSignatureData,
        testPayload,
        'non-existent-device'
      );
      
      expect(result.isValid).toBe(false);
      expect(result.deviceId).toBe('non-existent-device');
      expect(result.error).toBe('Device signature verification failed');
    });
  });

  describe('Signature Component Validation', () => {
    it('should validate correct signature components', () => {
      const result = verifier.validateSignatureComponents(
        'valid-base64url-signature',
        'another-valid-signature',
        'a'.repeat(64), // Valid challenge
        Date.now(), // Valid timestamp
        'b'.repeat(64) // Valid nonce
      );
      
      expect(result.isValid).toBe(true);
      expect(result.error).toBeUndefined();
    });

    it('should reject invalid device signature format', () => {
      const result = verifier.validateSignatureComponents(
        'invalid signature with spaces!',
        'valid-signature',
        'a'.repeat(64),
        Date.now(),
        'b'.repeat(64)
      );
      
      expect(result.isValid).toBe(false);
      expect(result.error).toBe('Invalid device signature format');
    });

    it('should reject invalid payload signature format', () => {
      const result = verifier.validateSignatureComponents(
        'valid-signature',
        'invalid signature with spaces!',
        'a'.repeat(64),
        Date.now(),
        'b'.repeat(64)
      );
      
      expect(result.isValid).toBe(false);
      expect(result.error).toBe('Invalid payload signature format');
    });

    it('should reject invalid challenge format', () => {
      const result = verifier.validateSignatureComponents(
        'valid-signature',
        'valid-signature',
        'short-challenge', // Too short
        Date.now(),
        'b'.repeat(64)
      );
      
      expect(result.isValid).toBe(false);
      expect(result.error).toBe('Invalid challenge format');
    });

    it('should reject invalid timestamp', () => {
      const result = verifier.validateSignatureComponents(
        'valid-signature',
        'valid-signature',
        'a'.repeat(64),
        0, // Invalid timestamp
        'b'.repeat(64)
      );
      
      expect(result.isValid).toBe(false);
      expect(result.error).toBe('Invalid timestamp');
    });

    it('should reject invalid nonce format', () => {
      const result = verifier.validateSignatureComponents(
        'valid-signature',
        'valid-signature',
        'a'.repeat(64),
        Date.now(),
        'short-nonce' // Too short
      );
      
      expect(result.isValid).toBe(false);
      expect(result.error).toBe('Invalid nonce format');
    });
  });

  describe('Cache Management', () => {
    it('should clear cache', async () => {
      // Load a key to populate cache
      await verifier.getDevicePublicKey(testDeviceId);
      expect(verifier.getCacheStats().size).toBe(1);
      
      verifier.clearCache();
      expect(verifier.getCacheStats().size).toBe(0);
    });

    it('should evict specific device from cache', async () => {
      // Load a key to populate cache
      await verifier.getDevicePublicKey(testDeviceId);
      expect(verifier.getCacheStats().size).toBe(1);
      
      const evicted = verifier.evictFromCache(testDeviceId);
      expect(evicted).toBe(true);
      expect(verifier.getCacheStats().size).toBe(0);
    });

    it('should return false when evicting non-existent cache entry', () => {
      const evicted = verifier.evictFromCache('non-existent-device');
      expect(evicted).toBe(false);
    });

    it('should provide accurate cache statistics', async () => {
      const stats1 = verifier.getCacheStats();
      expect(stats1.size).toBe(0);
      expect(stats1.keys).toEqual([]);
      
      await verifier.getDevicePublicKey(testDeviceId);
      
      const stats2 = verifier.getCacheStats();
      expect(stats2.size).toBe(1);
      expect(stats2.keys).toContain(testDeviceId);
    });
  });

  describe('Format Validation', () => {
    it('should validate correct base64url signature format', () => {
      const validSignatures = [
        'validBase64UrlSignature',
        'another-valid_signature',
        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
      ];
      
      validSignatures.forEach(signature => {
        expect(verifier.isValidSignatureFormat(signature)).toBe(true);
      });
    });

    it('should reject invalid signature formats', () => {
      const invalidSignatures = [
        'invalid signature with spaces',
        'invalid+signature/with=padding',
        'invalid!signature@with#special$chars',
        '', // Empty string
        'signature with\nnewline'
      ];
      
      invalidSignatures.forEach(signature => {
        expect(verifier.isValidSignatureFormat(signature)).toBe(false);
      });
    });
  });

  describe('Edge Cases', () => {
    it('should handle concurrent signature verifications', async () => {
      // Create multiple signatures
      const promises = Array.from({ length: 5 }, async (_, i) => {
        const data = new TextEncoder().encode(`test data ${i}`).buffer;
        const signatureBuffer = await webcrypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          testKeypair.privateKey,
          data
        );
        
        const bytes = new Uint8Array(signatureBuffer);
        const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
        const signature = btoa(binary)
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=/g, '');
        
        return verifier.verifySignatureWithKey(
          signature,
          data,
          await verifier.getDevicePublicKey(testDeviceId)
        );
      });
      
      const results = await Promise.all(promises);
      expect(results.every(result => result === true)).toBe(true);
    });

    it('should handle very large payloads', async () => {
      const largePayload = {
        data: 'x'.repeat(10000), // 10KB of data
        array: Array.from({ length: 1000 }, (_, i) => ({ id: i, value: `item-${i}` }))
      };
      
      const payloadString = JSON.stringify(largePayload, Object.keys(largePayload).sort());
      const payloadBuffer = new TextEncoder().encode(payloadString).buffer;
      
      const signatureBuffer = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        testKeypair.privateKey,
        payloadBuffer
      );
      
      const bytes = new Uint8Array(signatureBuffer);
      const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
      const signature = btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
      
      const isValid = await verifier.verifyPayloadSignature(
        signature,
        largePayload,
        testDeviceId
      );
      
      expect(isValid).toBe(true);
    });
  });
});

describe('SignatureVerifierUtils', () => {
  describe('Mock Data Creation', () => {
    it('should create valid mock device signature data', () => {
      const mockData = SignatureVerifierUtils.createMockDeviceSignatureData();
      
      expect(mockData.challenge).toHaveLength(64);
      expect(mockData.nonce).toHaveLength(64);
      expect(typeof mockData.timestamp).toBe('number');
      expect(mockData.timestamp).toBeGreaterThan(0);
    });

    it('should allow overrides in mock device signature data', () => {
      const customTimestamp = 1234567890;
      const mockData = SignatureVerifierUtils.createMockDeviceSignatureData({
        timestamp: customTimestamp
      });
      
      expect(mockData.timestamp).toBe(customTimestamp);
      expect(mockData.challenge).toHaveLength(64);
      expect(mockData.nonce).toHaveLength(64);
    });

    it('should create mock PEM public key', () => {
      const mockPEM = SignatureVerifierUtils.createMockPEMPublicKey();
      
      expect(mockPEM).toContain('-----BEGIN PUBLIC KEY-----');
      expect(mockPEM).toContain('-----END PUBLIC KEY-----');
      expect(typeof mockPEM).toBe('string');
    });
  });

  describe('Verification Result Validation', () => {
    it('should validate correct verification result structure', () => {
      const validResult = {
        isValid: true,
        deviceId: 'test-device'
      };
      
      expect(SignatureVerifierUtils.isValidVerificationResult(validResult)).toBe(true);
    });

    it('should validate verification result with error', () => {
      const resultWithError = {
        isValid: false,
        deviceId: 'test-device',
        error: 'Signature verification failed'
      };
      
      expect(SignatureVerifierUtils.isValidVerificationResult(resultWithError)).toBe(true);
    });

    it('should reject invalid verification result structures', () => {
      const invalidResults = [
        { isValid: 'true', deviceId: 'test' }, // Wrong type for isValid
        { isValid: true }, // Missing deviceId
        { deviceId: 'test' }, // Missing isValid
        { isValid: true, deviceId: 123 }, // Wrong type for deviceId
        { isValid: true, deviceId: 'test', error: 123 }, // Wrong type for error
        null,
        undefined,
        'invalid'
      ];
      
      invalidResults.forEach(result => {
        expect(SignatureVerifierUtils.isValidVerificationResult(result as any)).toBe(false);
      });
    });
  });
});