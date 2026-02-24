/**
 * Unit tests for ChallengeValidator
 */

import { ChallengeValidator } from '../../validators/ChallengeValidator';
import { ChallengeStorage } from '../../storage/ChallengeStorage';

describe('ChallengeValidator', () => {
  let validator: ChallengeValidator;
  let storage: ChallengeStorage;

  beforeEach(() => {
    storage = new ChallengeStorage({ intervalMs: 60000 }); // Longer interval for tests
    validator = new ChallengeValidator(storage);
  });

  afterEach(async () => {
    await validator.clear();
    validator.destroy();
  });

  describe('Challenge Generation', () => {
    it('should generate a challenge with token and nonce', async () => {
      const challenge = await validator.generateChallenge();
      
      expect(challenge.token).toBeDefined();
      expect(challenge.nonce).toBeDefined();
      expect(challenge.token).toHaveLength(64); // 32 bytes as hex
      expect(challenge.nonce).toHaveLength(64); // 32 bytes as hex
      expect(challenge.used).toBe(false);
      expect(challenge.expiresAt.getTime()).toBeGreaterThan(Date.now());
    });

    it('should generate unique challenges', async () => {
      const challenge1 = await validator.generateChallenge();
      const challenge2 = await validator.generateChallenge();
      
      expect(challenge1.token).not.toBe(challenge2.token);
      expect(challenge1.nonce).not.toBe(challenge2.nonce);
    });

    it('should generate challenge with 30-second TTL', async () => {
      const beforeGeneration = Date.now();
      const challenge = await validator.generateChallenge();
      const afterGeneration = Date.now();
      
      const expectedExpiry = beforeGeneration + 30000; // 30 seconds
      const actualExpiry = challenge.expiresAt.getTime();
      
      // Allow for small timing differences (±100ms)
      expect(actualExpiry).toBeGreaterThanOrEqual(expectedExpiry - 100);
      expect(actualExpiry).toBeLessThanOrEqual(afterGeneration + 30000 + 100);
    });

    it('should generate challenge with device ID and IP address', async () => {
      const deviceId = 'device-123';
      const ipAddress = '192.168.1.1';
      
      const challenge = await validator.generateChallenge(deviceId, ipAddress);
      
      expect(challenge.token).toBeDefined();
      expect(challenge.nonce).toBeDefined();
      
      // Verify the challenge was stored with device ID (indirectly through device query)
      const deviceChallenges = await validator.getChallengesForDevice(deviceId);
      expect(deviceChallenges).toHaveLength(1);
      expect(deviceChallenges[0]?.token).toBe(challenge.token);
    });
  });

  describe('Challenge Validation', () => {
    it('should validate a fresh challenge', async () => {
      const challenge = await validator.generateChallenge();
      const isValid = await validator.validateChallenge(challenge.token);
      expect(isValid).toBe(true);
    });

    it('should reject non-existent challenge', async () => {
      const isValid = await validator.validateChallenge('nonexistent-token');
      expect(isValid).toBe(false);
    });

    it('should reject expired challenge', async () => {
      // Create a challenge with very short TTL by directly using storage
      const shortTTL = 1; // 1ms
      const storedChallenge = await storage.create('test-token', 'test-nonce', undefined, undefined, shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const isValid = await validator.validateChallenge(storedChallenge.token);
      expect(isValid).toBe(false);
    });

    it('should reject used challenge', async () => {
      const challenge = await validator.generateChallenge();
      
      // Mark as used
      await validator.markChallengeUsed(challenge.token);
      
      const isValid = await validator.validateChallenge(challenge.token);
      expect(isValid).toBe(false);
    });
  });

  describe('Challenge Usage Tracking', () => {
    it('should mark challenge as used', async () => {
      const challenge = await validator.generateChallenge();
      
      await validator.markChallengeUsed(challenge.token);
      
      const retrievedChallenge = await validator.getChallenge(challenge.token);
      expect(retrievedChallenge?.used).toBe(true);
    });

    it('should throw error when marking non-existent challenge as used', async () => {
      await expect(validator.markChallengeUsed('nonexistent-token'))
        .rejects.toThrow('Challenge not found, expired, or already used');
    });

    it('should throw error when marking already used challenge', async () => {
      const challenge = await validator.generateChallenge();
      await validator.markChallengeUsed(challenge.token);
      
      await expect(validator.markChallengeUsed(challenge.token))
        .rejects.toThrow('Challenge not found, expired, or already used');
    });

    it('should throw error when marking expired challenge as used', async () => {
      // Create a challenge with very short TTL
      const shortTTL = 1; // 1ms
      const storedChallenge = await storage.create('test-token', 'test-nonce', undefined, undefined, shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      await expect(validator.markChallengeUsed(storedChallenge.token))
        .rejects.toThrow('Challenge not found, expired, or already used');
    });
  });

  describe('Challenge Retrieval', () => {
    it('should retrieve challenge details', async () => {
      const originalChallenge = await validator.generateChallenge();
      const retrievedChallenge = await validator.getChallenge(originalChallenge.token);
      
      expect(retrievedChallenge).not.toBeNull();
      expect(retrievedChallenge!.token).toBe(originalChallenge.token);
      expect(retrievedChallenge!.nonce).toBe(originalChallenge.nonce);
      expect(retrievedChallenge!.used).toBe(false);
    });

    it('should return null for non-existent challenge', async () => {
      const retrievedChallenge = await validator.getChallenge('nonexistent-token');
      expect(retrievedChallenge).toBeNull();
    });

    it('should return null for expired challenge', async () => {
      // Create a challenge with very short TTL
      const shortTTL = 1; // 1ms
      const storedChallenge = await storage.create('test-token', 'test-nonce', undefined, undefined, shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const retrievedChallenge = await validator.getChallenge(storedChallenge.token);
      expect(retrievedChallenge).toBeNull();
    });
  });

  describe('Validate and Consume Challenge', () => {
    it('should validate and consume a fresh challenge', async () => {
      const originalChallenge = await validator.generateChallenge();
      
      const consumedChallenge = await validator.validateAndConsumeChallenge(originalChallenge.token);
      
      expect(consumedChallenge.token).toBe(originalChallenge.token);
      expect(consumedChallenge.nonce).toBe(originalChallenge.nonce);
      
      // Verify it's now marked as used
      const retrievedChallenge = await validator.getChallenge(originalChallenge.token);
      expect(retrievedChallenge?.used).toBe(true);
    });

    it('should throw error for invalid challenge', async () => {
      await expect(validator.validateAndConsumeChallenge('invalid-token'))
        .rejects.toThrow('Invalid, expired, or already used challenge');
    });

    it('should throw error for expired challenge', async () => {
      // Create a challenge with very short TTL
      const shortTTL = 1; // 1ms
      const storedChallenge = await storage.create('test-token', 'test-nonce', undefined, undefined, shortTTL);
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      await expect(validator.validateAndConsumeChallenge(storedChallenge.token))
        .rejects.toThrow('Invalid, expired, or already used challenge');
    });

    it('should throw error for already used challenge', async () => {
      const challenge = await validator.generateChallenge();
      await validator.markChallengeUsed(challenge.token);
      
      await expect(validator.validateAndConsumeChallenge(challenge.token))
        .rejects.toThrow('Invalid, expired, or already used challenge');
    });

    it('should enforce single-use - second consumption should fail', async () => {
      const challenge = await validator.generateChallenge();
      
      // First consumption should succeed
      await validator.validateAndConsumeChallenge(challenge.token);
      
      // Second consumption should fail
      await expect(validator.validateAndConsumeChallenge(challenge.token))
        .rejects.toThrow('Invalid, expired, or already used challenge');
    });
  });

  describe('Device-based Queries', () => {
    it('should retrieve challenges for specific device', async () => {
      const deviceId = 'device-123';
      
      const challenge1 = await validator.generateChallenge(deviceId);
      const challenge2 = await validator.generateChallenge(deviceId);
      await validator.generateChallenge('other-device'); // Different device
      
      const deviceChallenges = await validator.getChallengesForDevice(deviceId);
      
      expect(deviceChallenges).toHaveLength(2);
      const tokens = deviceChallenges.map(c => c.token);
      expect(tokens).toContain(challenge1.token);
      expect(tokens).toContain(challenge2.token);
    });

    it('should return empty array for device with no challenges', async () => {
      const deviceChallenges = await validator.getChallengesForDevice('nonexistent-device');
      expect(deviceChallenges).toHaveLength(0);
    });
  });

  describe('Challenge Response Creation', () => {
    it('should create proper challenge response', async () => {
      const challenge = await validator.generateChallenge();
      const beforeResponse = Date.now();
      
      const response = validator.createChallengeResponse(challenge);
      const afterResponse = Date.now();
      
      expect(response.challenge).toBe(challenge.token);
      expect(response.nonce).toBe(challenge.nonce);
      expect(response.expiresAt).toEqual(challenge.expiresAt);
      expect(response.serverTimestamp.getTime()).toBeGreaterThanOrEqual(beforeResponse);
      expect(response.serverTimestamp.getTime()).toBeLessThanOrEqual(afterResponse);
    });
  });

  describe('Challenge Format Validation', () => {
    it('should validate correct challenge format', () => {
      const validToken = 'a'.repeat(64); // 64 hex characters
      expect(validator.validateChallengeFormat(validToken)).toBe(true);
    });

    it('should reject invalid challenge formats', () => {
      expect(validator.validateChallengeFormat('too-short')).toBe(false);
      expect(validator.validateChallengeFormat('a'.repeat(63))).toBe(false); // Too short
      expect(validator.validateChallengeFormat('a'.repeat(65))).toBe(false); // Too long
      expect(validator.validateChallengeFormat('g'.repeat(64))).toBe(false); // Invalid hex
      expect(validator.validateChallengeFormat('')).toBe(false); // Empty
    });
  });

  describe('Cleanup Operations', () => {
    it('should clean up expired challenges', async () => {
      // Create challenges with short TTL
      const shortTTL = 1; // 1ms
      await storage.create('token-1', 'nonce-1', undefined, undefined, shortTTL);
      await storage.create('token-2', 'nonce-2', undefined, undefined, shortTTL);
      await validator.generateChallenge(); // Normal TTL
      
      // Wait for expiration
      await new Promise(resolve => setTimeout(resolve, 10));
      
      const removedCount = await validator.cleanupExpiredChallenges();
      expect(removedCount).toBe(2);
    });

    it('should provide storage statistics', async () => {
      await validator.generateChallenge();
      await validator.generateChallenge();
      
      const stats = await validator.getStats();
      expect(stats.totalItems).toBe(2);
      expect(stats.activeItems).toBe(2);
      expect(stats.expiredItems).toBe(0);
    });

    it('should clear all challenges', async () => {
      await validator.generateChallenge();
      await validator.generateChallenge();
      
      await validator.clear();
      
      const stats = await validator.getStats();
      expect(stats.totalItems).toBe(0);
    });
  });

  describe('Edge Cases', () => {
    it('should handle concurrent challenge generation', async () => {
      const promises = Array.from({ length: 10 }, () => validator.generateChallenge());
      const challenges = await Promise.all(promises);
      
      // All challenges should be unique
      const tokens = challenges.map(c => c.token);
      const uniqueTokens = new Set(tokens);
      expect(uniqueTokens.size).toBe(10);
      
      const nonces = challenges.map(c => c.nonce);
      const uniqueNonces = new Set(nonces);
      expect(uniqueNonces.size).toBe(10);
    });

    it('should handle concurrent validation and consumption', async () => {
      const challenge = await validator.generateChallenge();
      
      // Try to consume the same challenge concurrently
      const promises = Array.from({ length: 5 }, () => 
        validator.validateAndConsumeChallenge(challenge.token).catch(err => err)
      );
      
      const results = await Promise.all(promises);
      
      // Only one should succeed, others should fail
      const successes = results.filter(r => !(r instanceof Error));
      const failures = results.filter(r => r instanceof Error);
      
      expect(successes).toHaveLength(1);
      expect(failures).toHaveLength(4);
    });
  });
});