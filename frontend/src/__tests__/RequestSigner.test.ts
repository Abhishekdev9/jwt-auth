/**
 * Unit tests for RequestSigner
 * 
 * Tests cover:
 * - Device signature creation (challenge + timestamp + nonce)
 * - Payload signature functionality
 * - Authentication header generation
 * - Integration with DeviceKeypairManager
 * - Error handling and edge cases
 */

import {
  WebCryptoRequestSigner,
  createRequestSigner,
  RequestSignerUtils,
  RequestSignatures,
  AuthHeaders,
  ChallengeData,
} from '../RequestSigner';
import { WebCryptoDeviceKeypairManager } from '../DeviceKeypairManager';
import { frontendTestUtils } from '../setupTests';

describe('RequestSigner', () => {
  let keypairManager: WebCryptoDeviceKeypairManager;
  let requestSigner: WebCryptoRequestSigner;

  beforeEach(async () => {
    frontendTestUtils.resetMocks();
    frontendTestUtils.mockSuccessfulCrypto();
    
    keypairManager = new WebCryptoDeviceKeypairManager();
    await keypairManager.generateKeypair();
    requestSigner = new WebCryptoRequestSigner(keypairManager);
  });

  afterEach(() => {
    keypairManager.clearKeypair();
  });

  describe('Challenge Signing', () => {
    test('should sign challenge data correctly', async () => {
      const challenge = 'a'.repeat(64);
      const timestamp = Date.now();
      const nonce = 'b'.repeat(64);

      const signature = await requestSigner.signChallenge(challenge, timestamp, nonce);

      expect(signature).toBeDefined();
      expect(typeof signature).toBe('string');
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
      expect(signature.length).toBeGreaterThan(0);
    });

    test('should create consistent signatures for same input', async () => {
      // Note: ECDSA signatures are non-deterministic, so we test that both signatures are valid
      // rather than identical. This is the correct behavior for cryptographic security.
      const challenge = 'a'.repeat(64);
      const timestamp = 1234567890000;
      const nonce = 'b'.repeat(64);

      const signature1 = await requestSigner.signChallenge(challenge, timestamp, nonce);
      const signature2 = await requestSigner.signChallenge(challenge, timestamp, nonce);

      // Both signatures should be valid, but may be different (ECDSA non-determinism)
      expect(RequestSignerUtils.isValidSignatureFormat(signature1)).toBe(true);
      expect(RequestSignerUtils.isValidSignatureFormat(signature2)).toBe(true);
      expect(signature1.length).toBeGreaterThan(0);
      expect(signature2.length).toBeGreaterThan(0);
    });

    test('should create different signatures for different inputs', async () => {
      const challenge = 'a'.repeat(64);
      const timestamp = Date.now();
      const nonce1 = 'b'.repeat(64);
      const nonce2 = 'c'.repeat(64);

      const signature1 = await requestSigner.signChallenge(challenge, timestamp, nonce1);
      const signature2 = await requestSigner.signChallenge(challenge, timestamp, nonce2);

      expect(signature1).not.toBe(signature2);
    });

    test('should throw error when no keypair is available', async () => {
      keypairManager.clearKeypair();

      await expect(
        requestSigner.signChallenge('challenge', Date.now(), 'nonce')
      ).rejects.toThrow('No valid keypair available');
    });

    test('should handle signing failures gracefully', async () => {
      // Mock signing failure
      jest.spyOn(keypairManager, 'signData').mockRejectedValueOnce(new Error('Signing failed'));

      await expect(
        requestSigner.signChallenge('challenge', Date.now(), 'nonce')
      ).rejects.toThrow('Failed to sign challenge');
    });

    test('should concatenate challenge data correctly', async () => {
      const challenge = 'test-challenge';
      const timestamp = 1234567890000;
      const nonce = 'test-nonce';

      // Mock signData to capture the input
      const signDataSpy = jest.spyOn(keypairManager, 'signData');
      
      await requestSigner.signChallenge(challenge, timestamp, nonce);

      expect(signDataSpy).toHaveBeenCalledTimes(1);

      // Verify the data that was signed
      const signedData = signDataSpy.mock.calls[0]?.[0];
      if (signedData) {
        const signedString = new TextDecoder().decode(signedData);
        expect(signedString).toBe(`${challenge}${timestamp}${nonce}`);
      }
    });
  });

  describe('Payload Signing', () => {
    test('should sign string payload correctly', async () => {
      const payload = 'test payload string';

      const signature = await requestSigner.signPayload(payload);

      expect(signature).toBeDefined();
      expect(typeof signature).toBe('string');
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should sign object payload correctly', async () => {
      const payload = { message: 'test', value: 42, nested: { key: 'value' } };

      const signature = await requestSigner.signPayload(payload);

      expect(signature).toBeDefined();
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should handle null payload', async () => {
      const signature = await requestSigner.signPayload(null);

      expect(signature).toBeDefined();
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should handle undefined payload', async () => {
      const signature = await requestSigner.signPayload(undefined);

      expect(signature).toBeDefined();
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should create consistent signatures for same object payload', async () => {
      // Note: ECDSA signatures are non-deterministic, so we test that both signatures are valid
      // and that the serialization is consistent rather than the signatures being identical
      const payload = { b: 2, a: 1, c: 3 };

      const signature1 = await requestSigner.signPayload(payload);
      const signature2 = await requestSigner.signPayload(payload);

      // Both signatures should be valid
      expect(RequestSignerUtils.isValidSignatureFormat(signature1)).toBe(true);
      expect(RequestSignerUtils.isValidSignatureFormat(signature2)).toBe(true);
      
      // Verify that the same data was signed by checking the serialization
      const signDataSpy = jest.spyOn(keypairManager, 'signData');
      await requestSigner.signPayload(payload);
      
      const signedData = signDataSpy.mock.calls[signDataSpy.mock.calls.length - 1]?.[0];
      if (signedData) {
        const signedString = new TextDecoder().decode(signedData);
        expect(signedString).toBe('{"a":1,"b":2,"c":3}'); // Sorted keys
      }
    });

    test('should create consistent signatures regardless of property order', async () => {
      // Test that serialization is consistent regardless of property order
      const payload1 = { a: 1, b: 2, c: 3 };
      const payload2 = { c: 3, a: 1, b: 2 };

      // Mock signData to capture the serialized data
      const signDataSpy = jest.spyOn(keypairManager, 'signData');
      
      await requestSigner.signPayload(payload1);
      const data1Call = signDataSpy.mock.calls[signDataSpy.mock.calls.length - 1];
      const data1 = data1Call?.[0] ? new TextDecoder().decode(data1Call[0]) : '';
      
      await requestSigner.signPayload(payload2);
      const data2Call = signDataSpy.mock.calls[signDataSpy.mock.calls.length - 1];
      const data2 = data2Call?.[0] ? new TextDecoder().decode(data2Call[0]) : '';

      // The serialized data should be identical
      expect(data1).toBe(data2);
      expect(data1).toBe('{"a":1,"b":2,"c":3}'); // Sorted keys
    });

    test('should handle primitive payloads', async () => {
      const numberSignature = await requestSigner.signPayload(42);
      const booleanSignature = await requestSigner.signPayload(true);

      expect(RequestSignerUtils.isValidSignatureFormat(numberSignature)).toBe(true);
      expect(RequestSignerUtils.isValidSignatureFormat(booleanSignature)).toBe(true);
      expect(numberSignature).not.toBe(booleanSignature);
    });

    test('should throw error when no keypair is available', async () => {
      keypairManager.clearKeypair();

      await expect(
        requestSigner.signPayload('test')
      ).rejects.toThrow('No valid keypair available');
    });

    test('should handle signing failures gracefully', async () => {
      jest.spyOn(keypairManager, 'signData').mockRejectedValueOnce(new Error('Signing failed'));

      await expect(
        requestSigner.signPayload('test')
      ).rejects.toThrow('Failed to sign payload');
    });
  });

  describe('Authentication Headers', () => {
    test('should create correct auth headers structure', () => {
      const signatures: RequestSignatures = {
        deviceSignature: 'device-sig',
        payloadSignature: 'payload-sig',
        timestamp: 1234567890000,
        nonce: 'test-nonce',
        challenge: 'test-challenge'
      };
      const jwtToken = 'test-jwt-token';

      const headers = requestSigner.createAuthHeaders(signatures, jwtToken);

      expect(headers).toEqual({
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890000',
        'X-Nonce': 'test-nonce',
        'X-Challenge': 'test-challenge',
        'Authorization': 'Bearer test-jwt-token'
      });
    });

    test('should validate auth headers structure', () => {
      const validHeaders: AuthHeaders = {
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890000',
        'X-Nonce': 'test-nonce',
        'X-Challenge': 'test-challenge',
        'Authorization': 'Bearer token'
      };

      expect(RequestSignerUtils.validateAuthHeaders(validHeaders)).toBe(true);
    });

    test('should reject incomplete auth headers', () => {
      const incompleteHeaders = {
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        // Missing other required headers
      } as AuthHeaders;

      expect(RequestSignerUtils.validateAuthHeaders(incompleteHeaders)).toBe(false);
    });
  });

  describe('Complete Request Signing', () => {
    test('should sign complete request successfully', async () => {
      const challengeData: ChallengeData = {
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      };
      const payload = { message: 'test request' };
      const jwtToken = 'test-jwt-token';

      const headers = await requestSigner.signRequest(challengeData, payload, jwtToken);

      expect(RequestSignerUtils.validateAuthHeaders(headers)).toBe(true);
      expect(headers['Authorization']).toBe('Bearer test-jwt-token');
      expect(headers['X-Challenge']).toBe(challengeData.challenge);
      expect(headers['X-Nonce']).toBe(challengeData.nonce);
      expect(parseInt(headers['X-Timestamp'])).toBeCloseTo(Date.now(), -2);
    });

    test('should reject expired challenge', async () => {
      const challengeData: ChallengeData = {
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() - 1000), // Expired 1 second ago
        serverTimestamp: new Date()
      };
      const payload = { message: 'test request' };
      const jwtToken = 'test-jwt-token';

      await expect(
        requestSigner.signRequest(challengeData, payload, jwtToken)
      ).rejects.toThrow('Challenge has expired');
    });

    test('should handle signing failures in complete request', async () => {
      const challengeData: ChallengeData = {
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      };

      jest.spyOn(keypairManager, 'signData').mockRejectedValueOnce(new Error('Signing failed'));

      await expect(
        requestSigner.signRequest(challengeData, {}, 'token')
      ).rejects.toThrow('Failed to sign request');
    });
  });

  describe('Validation and Utility Methods', () => {
    test('should validate challenge data correctly', () => {
      const validChallengeData: ChallengeData = {
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      };

      expect(requestSigner.validateChallengeData(validChallengeData)).toBe(true);
    });

    test('should reject invalid challenge data', () => {
      const invalidChallengeData = {
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        // Missing expiresAt and serverTimestamp
      } as ChallengeData;

      expect(requestSigner.validateChallengeData(invalidChallengeData)).toBe(false);
    });

    test('should return device ID from keypair manager', () => {
      const deviceId = requestSigner.getDeviceId();
      expect(deviceId).toBe(keypairManager.getDeviceId());
    });

    test('should check if signer is ready', () => {
      expect(requestSigner.isReady()).toBe(true);

      keypairManager.clearKeypair();
      expect(requestSigner.isReady()).toBe(false);
    });
  });

  describe('Error Handling and Edge Cases', () => {
    test('should handle empty string inputs gracefully', async () => {
      const signature = await requestSigner.signChallenge('', 0, '');
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should handle very large timestamps', async () => {
      const largeTimestamp = Number.MAX_SAFE_INTEGER;
      const signature = await requestSigner.signChallenge('challenge', largeTimestamp, 'nonce');
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should handle complex nested objects in payload', async () => {
      const complexPayload = {
        level1: {
          level2: {
            level3: {
              array: [1, 2, 3],
              boolean: true,
              null: null,
              string: 'test'
            }
          }
        }
      };

      const signature = await requestSigner.signPayload(complexPayload);
      expect(RequestSignerUtils.isValidSignatureFormat(signature)).toBe(true);
    });

    test('should handle circular references in payload', async () => {
      const circularPayload: any = { a: 1 };
      circularPayload.self = circularPayload;

      // Should not throw error, but may not produce meaningful signature
      await expect(requestSigner.signPayload(circularPayload)).rejects.toThrow();
    });
  });
});

describe('RequestSignerUtils', () => {
  describe('Signature Format Validation', () => {
    test('should validate correct base64url signatures', () => {
      const validSignatures = [
        'SGVsbG8gV29ybGQ',
        'YWJjZGVmZ2hpams',
        'MTIzNDU2Nzg5MA',
        'QWxwaGFCZXRhR2FtbWE'
      ];

      validSignatures.forEach(sig => {
        expect(RequestSignerUtils.isValidSignatureFormat(sig)).toBe(true);
      });
    });

    test('should reject invalid signature formats', () => {
      const invalidSignatures = [
        '', // empty
        'invalid+chars/', // contains + and /
        'invalid=padding', // contains padding
        'invalid chars!', // contains invalid characters
        '   ', // whitespace only
      ];

      invalidSignatures.forEach(sig => {
        expect(RequestSignerUtils.isValidSignatureFormat(sig)).toBe(false);
      });
    });
  });

  describe('Timestamp Validation', () => {
    test('should validate timestamps within tolerance', () => {
      const now = Date.now();
      const tolerance = 30000; // 30 seconds

      expect(RequestSignerUtils.isValidTimestamp(now, tolerance)).toBe(true);
      expect(RequestSignerUtils.isValidTimestamp(now - 29000, tolerance)).toBe(true);
      expect(RequestSignerUtils.isValidTimestamp(now + 29000, tolerance)).toBe(true);
    });

    test('should reject timestamps outside tolerance', () => {
      const now = Date.now();
      const tolerance = 30000; // 30 seconds

      expect(RequestSignerUtils.isValidTimestamp(now - 31000, tolerance)).toBe(false);
      expect(RequestSignerUtils.isValidTimestamp(now + 31000, tolerance)).toBe(false);
    });

    test('should use default tolerance when not specified', () => {
      const now = Date.now();

      expect(RequestSignerUtils.isValidTimestamp(now)).toBe(true);
      expect(RequestSignerUtils.isValidTimestamp(now - 29000)).toBe(true);
      expect(RequestSignerUtils.isValidTimestamp(now - 31000)).toBe(false);
    });
  });

  describe('Nonce Format Validation', () => {
    test('should validate correct nonce format', () => {
      const validNonces = [
        'a'.repeat(64),
        'f'.repeat(64),
        '0'.repeat(64),
        '1234567890abcdef'.repeat(4)
      ];

      validNonces.forEach(nonce => {
        expect(RequestSignerUtils.isValidNonceFormat(nonce)).toBe(true);
      });
    });

    test('should reject invalid nonce formats', () => {
      const invalidNonces = [
        '', // empty
        'a'.repeat(63), // too short
        'a'.repeat(65), // too long
        'g'.repeat(64), // invalid hex character
        '!'.repeat(64), // invalid characters
      ];

      invalidNonces.forEach(nonce => {
        expect(RequestSignerUtils.isValidNonceFormat(nonce)).toBe(false);
      });
    });
  });

  describe('Challenge Format Validation', () => {
    test('should validate correct challenge format', () => {
      const validChallenges = [
        'a'.repeat(64),
        'f'.repeat(64),
        '0'.repeat(64),
        '1234567890abcdef'.repeat(4)
      ];

      validChallenges.forEach(challenge => {
        expect(RequestSignerUtils.isValidChallengeFormat(challenge)).toBe(true);
      });
    });

    test('should reject invalid challenge formats', () => {
      const invalidChallenges = [
        '', // empty
        'a'.repeat(63), // too short
        'a'.repeat(65), // too long
        'g'.repeat(64), // invalid hex character
        '!'.repeat(64), // invalid characters
      ];

      invalidChallenges.forEach(challenge => {
        expect(RequestSignerUtils.isValidChallengeFormat(challenge)).toBe(false);
      });
    });
  });

  describe('Mock Challenge Data Creation', () => {
    test('should create valid mock challenge data', () => {
      const mockData = RequestSignerUtils.createMockChallengeData();

      expect(mockData.challenge).toBe('a'.repeat(64));
      expect(mockData.nonce).toBe('b'.repeat(64));
      expect(mockData.expiresAt).toBeInstanceOf(Date);
      expect(mockData.serverTimestamp).toBeInstanceOf(Date);
      expect(mockData.expiresAt.getTime()).toBeGreaterThan(mockData.serverTimestamp.getTime());
    });

    test('should allow overriding mock data properties', () => {
      const customChallenge = 'custom-challenge';
      const mockData = RequestSignerUtils.createMockChallengeData({
        challenge: customChallenge
      });

      expect(mockData.challenge).toBe(customChallenge);
      expect(mockData.nonce).toBe('b'.repeat(64)); // Default value
    });
  });

  describe('Auth Headers Validation', () => {
    test('should validate complete auth headers', () => {
      const validHeaders: AuthHeaders = {
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890000',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      };

      expect(RequestSignerUtils.validateAuthHeaders(validHeaders)).toBe(true);
    });

    test('should reject headers with missing fields', () => {
      const incompleteHeaders = {
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        // Missing other required headers
      } as AuthHeaders;

      expect(RequestSignerUtils.validateAuthHeaders(incompleteHeaders)).toBe(false);
    });

    test('should reject headers with empty values', () => {
      const emptyValueHeaders: AuthHeaders = {
        'X-Device-Signature': '',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890000',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      };

      expect(RequestSignerUtils.validateAuthHeaders(emptyValueHeaders)).toBe(false);
    });
  });
});

describe('Factory Function', () => {
  test('should create RequestSigner instance', async () => {
    frontendTestUtils.resetMocks();
    frontendTestUtils.mockSuccessfulCrypto();
    
    const keypairManager = new WebCryptoDeviceKeypairManager();
    await keypairManager.generateKeypair();
    
    const signer = createRequestSigner(keypairManager);
    
    expect(signer).toBeInstanceOf(WebCryptoRequestSigner);
    expect(signer.isReady()).toBe(true);
    
    keypairManager.clearKeypair();
  });
});

describe('Integration with DeviceKeypairManager', () => {
  let keypairManager: WebCryptoDeviceKeypairManager;
  let requestSigner: WebCryptoRequestSigner;

  beforeEach(async () => {
    frontendTestUtils.resetMocks();
    frontendTestUtils.mockSuccessfulCrypto();
    
    keypairManager = new WebCryptoDeviceKeypairManager();
    await keypairManager.generateKeypair();
    requestSigner = new WebCryptoRequestSigner(keypairManager);
  });

  afterEach(() => {
    keypairManager.clearKeypair();
  });

  test('should work with key rotation', async () => {
    const originalSignature = await requestSigner.signPayload('test');
    
    await keypairManager.rotateKeypair('Test rotation');
    
    const newSignature = await requestSigner.signPayload('test');
    
    // Signatures should be different after key rotation
    expect(newSignature).not.toBe(originalSignature);
    expect(RequestSignerUtils.isValidSignatureFormat(newSignature)).toBe(true);
  });

  test('should handle keypair manager state changes', async () => {
    expect(requestSigner.isReady()).toBe(true);
    
    keypairManager.clearKeypair();
    expect(requestSigner.isReady()).toBe(false);
    
    await keypairManager.generateKeypair();
    expect(requestSigner.isReady()).toBe(true);
  });

  test('should maintain device ID consistency', async () => {
    const deviceId1 = requestSigner.getDeviceId();
    const deviceId2 = keypairManager.getDeviceId();
    
    expect(deviceId1).toBe(deviceId2);
    expect(deviceId1).not.toBeNull();
  });
});