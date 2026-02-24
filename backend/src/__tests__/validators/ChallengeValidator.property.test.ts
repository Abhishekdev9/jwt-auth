/**
 * Property-based tests for ChallengeValidator
 * 
 * These tests validate universal properties that should hold across all inputs
 * and execution scenarios for the challenge validation system.
 */

import fc from 'fast-check';
import { ChallengeValidator } from '../../validators/ChallengeValidator';
import { ChallengeStorage } from '../../storage/ChallengeStorage';

describe('ChallengeValidator Property Tests', () => {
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

  /**
   * Property 6: Challenge Uniqueness and TTL
   * For any set of challenge token requests, the system should generate unique challenges
   * with exactly 30-second TTL, and no two concurrent challenges should be identical.
   * **Validates: Requirements 2.2**
   */
  test('Property 6: Challenge Uniqueness and TTL', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 50 }), // Number of challenges to generate
        async (challengeCount: number) => {
          const challenges: any[] = [];
          const generationTimes: { before: number; after: number }[] = [];
          
          // Generate multiple challenges
          for (let i = 0; i < challengeCount; i++) {
            const beforeGeneration = Date.now();
            const challenge = await validator.generateChallenge();
            const afterGeneration = Date.now();
            
            challenges.push(challenge);
            generationTimes.push({ before: beforeGeneration, after: afterGeneration });
          }
          
          // Property 1: All challenge tokens should be unique
          const tokens = challenges.map(c => c.token);
          const uniqueTokens = new Set(tokens);
          const tokensUnique = uniqueTokens.size === challengeCount;
          
          // Property 2: All nonces should be unique
          const nonces = challenges.map(c => c.nonce);
          const uniqueNonces = new Set(nonces);
          const noncesUnique = uniqueNonces.size === challengeCount;
          
          // Property 3: All challenges should have exactly 30-second TTL (±100ms tolerance for timing)
          const ttlCorrect = challenges.every((challenge, index) => {
            const expectedExpiry = generationTimes[index]!.before + 30000; // 30 seconds
            const actualExpiry = challenge.expiresAt.getTime();
            const tolerance = 100; // 100ms tolerance
            
            return Math.abs(actualExpiry - expectedExpiry) <= tolerance;
          });
          
          // Property 4: All challenges should be initially unused
          const allUnused = challenges.every(c => c.used === false);
          
          // Property 5: All challenges should have proper format (64 hex characters)
          const formatCorrect = challenges.every(c => 
            validator.validateChallengeFormat(c.token) && 
            validator.validateChallengeFormat(c.nonce)
          );
          
          return tokensUnique && noncesUnique && ttlCorrect && allUnused && formatCorrect;
        }
      ),
      { numRuns: 20 } // Reduced runs for async operations
    );
  });

  /**
   * Property 7: Challenge Single-Use Enforcement
   * For any challenge token, it can only be used once successfully, and any subsequent
   * attempts to use the same challenge should be rejected.
   * **Validates: Requirements 2.4, 2.5**
   */
  test('Property 7: Challenge Single-Use Enforcement', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 10 }), // Number of challenges to test
        fc.integer({ min: 2, max: 5 }),  // Number of usage attempts per challenge
        async (challengeCount: number, usageAttempts: number) => {
          const challenges = [];
          
          // Generate challenges
          for (let i = 0; i < challengeCount; i++) {
            const challenge = await validator.generateChallenge();
            challenges.push(challenge);
          }
          
          // Test single-use enforcement for each challenge
          for (const challenge of challenges) {
            const results = [];
            
            // Attempt to use the challenge multiple times
            for (let attempt = 0; attempt < usageAttempts; attempt++) {
              try {
                await validator.validateAndConsumeChallenge(challenge.token);
                results.push('success');
              } catch (error) {
                results.push('failure');
              }
            }
            
            // Property: Only the first attempt should succeed
            const successCount = results.filter(r => r === 'success').length;
            const failureCount = results.filter(r => r === 'failure').length;
            
            if (successCount !== 1 || failureCount !== usageAttempts - 1) {
              return false;
            }
            
            // Property: Challenge should be marked as used after first consumption
            const challengeAfterUse = await validator.getChallenge(challenge.token);
            if (!challengeAfterUse || !challengeAfterUse.used) {
              return false;
            }
          }
          
          return true;
        }
      ),
      { numRuns: 15 }
    );
  });

  /**
   * Property 8: Expired Challenge Rejection
   * For any challenge token that has exceeded its TTL, all requests using that
   * challenge should be rejected regardless of other validity factors.
   * **Validates: Requirements 2.3**
   */
  test('Property 8: Expired Challenge Rejection', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 10 }), // Number of challenges to test
        async (challengeCount: number) => {
          const challenges = [];
          
          // Create challenges with very short TTL using storage directly
          for (let i = 0; i < challengeCount; i++) {
            const token = `test-token-${i}-${Date.now()}`;
            const nonce = `test-nonce-${i}-${Date.now()}`;
            const shortTTL = 1; // 1ms TTL
            
            const storedChallenge = await storage.create(token, nonce, undefined, undefined, shortTTL);
            challenges.push(storedChallenge);
          }
          
          // Wait for all challenges to expire
          await new Promise(resolve => setTimeout(resolve, 10));
          
          // Test that all expired challenges are rejected
          for (const challenge of challenges) {
            // Property 1: Validation should fail
            const isValid = await validator.validateChallenge(challenge.token);
            if (isValid) {
              return false;
            }
            
            // Property 2: Retrieval should return null
            const retrieved = await validator.getChallenge(challenge.token);
            if (retrieved !== null) {
              return false;
            }
            
            // Property 3: Consumption should fail
            try {
              await validator.validateAndConsumeChallenge(challenge.token);
              return false; // Should have thrown an error
            } catch (error) {
              // Expected behavior
            }
            
            // Property 4: Marking as used should fail
            try {
              await validator.markChallengeUsed(challenge.token);
              return false; // Should have thrown an error
            } catch (error) {
              // Expected behavior
            }
          }
          
          return true;
        }
      ),
      { numRuns: 10 }
    );
  });

  /**
   * Property: Challenge Format Consistency
   * For any generated challenge, the token and nonce should follow consistent format rules.
   */
  test('Property: Challenge Format Consistency', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 20 }),
        fc.option(fc.string({ minLength: 1, maxLength: 50 })), // Optional device ID
        fc.option(fc.string({ minLength: 7, maxLength: 15 })), // Optional IP address
        async (challengeCount: number, deviceId: string | null, ipAddress: string | null) => {
          const challenges = [];
          
          // Generate challenges with optional parameters
          for (let i = 0; i < challengeCount; i++) {
            const challenge = await validator.generateChallenge(
              deviceId || undefined,
              ipAddress || undefined
            );
            challenges.push(challenge);
          }
          
          // Property 1: All tokens should be 64-character hex strings
          const tokensValid = challenges.every(c => 
            typeof c.token === 'string' &&
            c.token.length === 64 &&
            /^[a-f0-9]{64}$/i.test(c.token)
          );
          
          // Property 2: All nonces should be 64-character hex strings
          const noncesValid = challenges.every(c => 
            typeof c.nonce === 'string' &&
            c.nonce.length === 64 &&
            /^[a-f0-9]{64}$/i.test(c.nonce)
          );
          
          // Property 3: All challenges should have valid timestamps
          const timestampsValid = challenges.every(c => 
            c.createdAt instanceof Date &&
            c.expiresAt instanceof Date &&
            c.expiresAt.getTime() > c.createdAt.getTime()
          );
          
          // Property 4: Format validation should pass for all generated tokens
          const formatValidationPasses = challenges.every(c => 
            validator.validateChallengeFormat(c.token) &&
            validator.validateChallengeFormat(c.nonce)
          );
          
          return tokensValid && noncesValid && timestampsValid && formatValidationPasses;
        }
      ),
      { numRuns: 15 }
    );
  });

  /**
   * Property: Concurrent Challenge Generation Safety
   * For any number of concurrent challenge generation requests, all generated
   * challenges should be unique and properly formatted.
   */
  test('Property: Concurrent Challenge Generation Safety', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 5, max: 20 }), // Number of concurrent requests
        async (concurrentCount: number) => {
          // Generate challenges concurrently
          const promises = Array.from({ length: concurrentCount }, (_, i) => 
            validator.generateChallenge(`device-${i}`, `192.168.1.${i + 1}`)
          );
          
          const challenges = await Promise.all(promises);
          
          // Property 1: All challenges should be unique
          const tokens = challenges.map(c => c.token);
          const uniqueTokens = new Set(tokens);
          const tokensUnique = uniqueTokens.size === concurrentCount;
          
          const nonces = challenges.map(c => c.nonce);
          const uniqueNonces = new Set(nonces);
          const noncesUnique = uniqueNonces.size === concurrentCount;
          
          // Property 2: All challenges should be valid
          const allValid = await Promise.all(
            challenges.map(c => validator.validateChallenge(c.token))
          );
          const validityCorrect = allValid.every(valid => valid === true);
          
          // Property 3: All challenges should be retrievable
          const retrievedChallenges = await Promise.all(
            challenges.map(c => validator.getChallenge(c.token))
          );
          const allRetrievable = retrievedChallenges.every(c => c !== null);
          
          return tokensUnique && noncesUnique && validityCorrect && allRetrievable;
        }
      ),
      { numRuns: 10 }
    );
  });

  /**
   * Property: Challenge Response Structure Consistency
   * For any generated challenge, the challenge response should have consistent structure.
   */
  test('Property: Challenge Response Structure Consistency', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 10 }),
        async (challengeCount: number) => {
          const challenges: any[] = [];
          const responses: any[] = [];
          
          // Generate challenges and responses
          for (let i = 0; i < challengeCount; i++) {
            const challenge = await validator.generateChallenge();
            const response = validator.createChallengeResponse(challenge);
            
            challenges.push(challenge);
            responses.push(response);
          }
          
          // Property 1: Response should contain all required fields
          const structureValid = responses.every(response => 
            typeof response.challenge === 'string' &&
            typeof response.nonce === 'string' &&
            response.expiresAt instanceof Date &&
            response.serverTimestamp instanceof Date
          );
          
          // Property 2: Response data should match challenge data
          const dataMatches = responses.every((response, index) => {
            const challenge = challenges[index]!;
            return response.challenge === challenge.token &&
                   response.nonce === challenge.nonce &&
                   response.expiresAt.getTime() === challenge.expiresAt.getTime();
          });
          
          // Property 3: Server timestamp should be reasonable (within last few seconds)
          const now = Date.now();
          const timestampsReasonable = responses.every(response => 
            Math.abs(now - response.serverTimestamp.getTime()) < 5000 // Within 5 seconds
          );
          
          return structureValid && dataMatches && timestampsReasonable;
        }
      ),
      { numRuns: 15 }
    );
  });
});