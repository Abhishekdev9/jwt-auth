/**
 * Property-based tests for DeviceKeypairManager
 * 
 * This file contains property-based tests that validate universal properties
 * of the DeviceKeypairManager across many randomly generated inputs.
 * 
 * **Validates: Requirements 1.1**
 */

import fc from 'fast-check';
import {
  WebCryptoDeviceKeypairManager,
  DeviceKeypairUtils,
  DeviceKeypair,
} from '../DeviceKeypairManager';
import { frontendTestUtils } from '../setupTests';

describe('DeviceKeypairManager Property-Based Tests', () => {
  beforeEach(() => {
    frontendTestUtils.resetMocks();
    frontendTestUtils.mockSuccessfulCrypto();
  });

  /**
   * Property 1: Device Keypair Uniqueness
   * For any set of device registrations, each device should receive a unique keypair,
   * and no two devices should share the same public or private key.
   * **Validates: Requirements 1.1**
   */
  test('Property 1: Device Keypair Uniqueness - each device gets unique keypairs', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 2, max: 10 }), // Generate 2-10 keypairs for comparison
        async (numKeypairs: number) => {
          const managers: WebCryptoDeviceKeypairManager[] = [];
          const keypairs: DeviceKeypair[] = [];
          const deviceIds: string[] = [];
          const publicKeys: CryptoKey[] = [];
          const privateKeys: CryptoKey[] = [];

          try {
            // Generate multiple keypairs
            for (let i = 0; i < numKeypairs; i++) {
              const manager = new WebCryptoDeviceKeypairManager();
              const keypair = await manager.generateKeypair();
              
              managers.push(manager);
              keypairs.push(keypair);
              deviceIds.push(keypair.deviceId);
              publicKeys.push(keypair.publicKey);
              privateKeys.push(keypair.privateKey);
            }

            // Verify all device IDs are unique
            const uniqueDeviceIds = new Set(deviceIds);
            const deviceIdsUnique = uniqueDeviceIds.size === deviceIds.length;

            // Verify all device IDs are valid UUIDs
            const allDeviceIdsValid = deviceIds.every(id => 
              DeviceKeypairUtils.isValidDeviceId(id)
            );

            // Verify all public keys are different objects
            // (We can't compare key material directly due to non-extractable private keys,
            // but we can verify they are different CryptoKey objects)
            const publicKeysUnique = publicKeys.every((key, index) => 
              publicKeys.slice(index + 1).every(otherKey => key !== otherKey)
            );

            // Verify all private keys are different objects
            const privateKeysUnique = privateKeys.every((key, index) => 
              privateKeys.slice(index + 1).every(otherKey => key !== otherKey)
            );

            // Verify all keypairs have correct algorithm properties
            const allKeysValidAlgorithm = [...publicKeys, ...privateKeys].every(key =>
              DeviceKeypairUtils.isValidDeviceKey(
                key, 
                key.type as 'public' | 'private'
              )
            );

            // Verify creation timestamps are reasonable (within last few seconds)
            const now = Date.now();
            const allTimestampsReasonable = keypairs.every(kp => 
              Math.abs(now - kp.createdAt.getTime()) < 5000 // Within 5 seconds
            );

            // Clean up
            managers.forEach(manager => manager.clearKeypair());

            return deviceIdsUnique && 
                   allDeviceIdsValid && 
                   publicKeysUnique && 
                   privateKeysUnique && 
                   allKeysValidAlgorithm &&
                   allTimestampsReasonable;
          } catch (error) {
            // Clean up on error
            managers.forEach(manager => manager.clearKeypair());
            return false;
          }
        }
      ),
      { 
        numRuns: 50, // Reduced for async operations
        verbose: true,
      }
    );
  });

  /**
   * Property 2: Keypair Generation Consistency
   * For any valid keypair generation request, the result should always contain
   * valid ECDSA P-256 keys with proper structure and properties.
   */
  test('Property 2: Keypair Generation Consistency - all generated keypairs are valid', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 5 }), // Number of sequential generations
        async (iterations: number) => {
          const manager = new WebCryptoDeviceKeypairManager();
          let allValid = true;

          try {
            for (let i = 0; i < iterations; i++) {
              const keypair = await manager.generateKeypair();

              // Verify keypair structure
              const hasValidStructure = 
                keypair &&
                keypair.publicKey &&
                keypair.privateKey &&
                keypair.deviceId &&
                keypair.createdAt instanceof Date;

              // Verify key types
              const hasValidKeyTypes = 
                keypair.publicKey.type === 'public' &&
                keypair.privateKey.type === 'private';

              // Verify algorithm
              const hasValidAlgorithm = 
                DeviceKeypairUtils.isValidDeviceKey(keypair.publicKey, 'public') &&
                DeviceKeypairUtils.isValidDeviceKey(keypair.privateKey, 'private');

              // Verify device ID format
              const hasValidDeviceId = DeviceKeypairUtils.isValidDeviceId(keypair.deviceId);

              if (!hasValidStructure || !hasValidKeyTypes || !hasValidAlgorithm || !hasValidDeviceId) {
                allValid = false;
                break;
              }

              // For subsequent iterations, generate new keypair (simulating rotation)
              if (i < iterations - 1) {
                await manager.rotateKeypair(`Iteration ${i + 1}`);
              }
            }

            return allValid;
          } catch (error) {
            return false;
          } finally {
            manager.clearKeypair();
          }
        }
      ),
      { 
        numRuns: 30,
        verbose: true,
      }
    );
  });

  /**
   * Property 3: Key Rotation Uniqueness
   * For any sequence of key rotations, each rotation should produce a new unique keypair
   * that is different from all previous keypairs for the same device.
   */
  test('Property 3: Key Rotation Uniqueness - rotated keys are always different', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.string({ minLength: 5, maxLength: 50 }), { minLength: 1, maxLength: 5 }), // Rotation reasons
        async (rotationReasons: string[]) => {
          const manager = new WebCryptoDeviceKeypairManager();
          const seenDeviceIds = new Set<string>();
          const seenPublicKeys = new Set<CryptoKey>();
          const seenPrivateKeys = new Set<CryptoKey>();

          try {
            // Generate initial keypair
            let currentKeypair = await manager.generateKeypair();
            seenDeviceIds.add(currentKeypair.deviceId);
            seenPublicKeys.add(currentKeypair.publicKey);
            seenPrivateKeys.add(currentKeypair.privateKey);

            // Perform rotations
            for (const reason of rotationReasons) {
              const newKeypair = await manager.rotateKeypair(reason);

              // Verify new keypair is different from all previous ones
              const deviceIdUnique = !seenDeviceIds.has(newKeypair.deviceId);
              const publicKeyUnique = !seenPublicKeys.has(newKeypair.publicKey);
              const privateKeyUnique = !seenPrivateKeys.has(newKeypair.privateKey);

              if (!deviceIdUnique || !publicKeyUnique || !privateKeyUnique) {
                return false;
              }

              // Add to seen sets
              seenDeviceIds.add(newKeypair.deviceId);
              seenPublicKeys.add(newKeypair.publicKey);
              seenPrivateKeys.add(newKeypair.privateKey);

              currentKeypair = newKeypair;
            }

            // Verify rotation history is maintained correctly
            const history = manager.getKeyRotationHistory();
            const historyLengthCorrect = history.length === rotationReasons.length;
            const historyReasonsCorrect = history.every((record, index) => 
              record.reason === rotationReasons[index]
            );

            return historyLengthCorrect && historyReasonsCorrect;
          } catch (error) {
            return false;
          } finally {
            manager.clearKeypair();
          }
        }
      ),
      { 
        numRuns: 25,
        verbose: true,
      }
    );
  });

  /**
   * Property 4: Data Signing Determinism
   * For any given data and keypair, signing the same data multiple times should
   * produce valid signatures (though ECDSA signatures are probabilistic, they should all verify).
   */
  test('Property 4: Data Signing Determinism - signatures are always valid for same keypair', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.uint8Array({ minLength: 1, maxLength: 1000 }), { minLength: 1, maxLength: 10 }), // Test data arrays
        async (testDataArrays: Uint8Array[]) => {
          const manager = new WebCryptoDeviceKeypairManager();

          try {
            await manager.generateKeypair();
            const publicKey = await manager.getPublicKey();

            // Sign each test data array
            for (const testData of testDataArrays) {
              const signature = await manager.signData(testData.buffer as ArrayBuffer);

              // Verify signature properties
              const signatureValid = 
                signature instanceof ArrayBuffer &&
                signature.byteLength === 64; // ECDSA P-256 signature length

              if (!signatureValid) {
                return false;
              }

              // Verify signature can be verified (mock always returns true)
              const verificationResult = await crypto.subtle.verify(
                { name: 'ECDSA', hash: 'SHA-256' },
                publicKey,
                signature,
                testData.buffer as ArrayBuffer
              );

              if (!verificationResult) {
                return false;
              }
            }

            return true;
          } catch (error) {
            return false;
          } finally {
            manager.clearKeypair();
          }
        }
      ),
      { 
        numRuns: 20,
        verbose: true,
      }
    );
  });

  /**
   * Property 5: Storage and Cleanup Consistency
   * For any sequence of operations, proper cleanup should always leave the manager
   * in a clean state with no accessible keypair data.
   */
  test('Property 5: Storage and Cleanup Consistency - cleanup always works correctly', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.record({
          generateKeypair: fc.boolean(),
          performRotations: fc.integer({ min: 0, max: 3 }),
          performSigning: fc.boolean(),
        }),
        async (operations) => {
          const manager = new WebCryptoDeviceKeypairManager();

          try {
            // Perform various operations
            if (operations.generateKeypair) {
              await manager.generateKeypair();

              // Perform rotations if requested
              for (let i = 0; i < operations.performRotations; i++) {
                await manager.rotateKeypair(`Test rotation ${i}`);
              }

              // Perform signing if requested
              if (operations.performSigning) {
                const testData = new TextEncoder().encode('test data');
                await manager.signData(testData.buffer);
              }
            }

            // Clear the keypair
            manager.clearKeypair();

            // Verify clean state
            const isCleanState = 
              !manager.isKeypairValid() &&
              manager.getDeviceId() === null &&
              manager.getKeyRotationHistory().length === 0;

            // Verify operations fail after cleanup
            let operationsFailAfterCleanup = true;
            try {
              await manager.getPublicKey();
              operationsFailAfterCleanup = false; // Should have thrown
            } catch (error) {
              // Expected to fail
            }

            try {
              const testData = new TextEncoder().encode('test');
              await manager.signData(testData.buffer);
              operationsFailAfterCleanup = false; // Should have thrown
            } catch (error) {
              // Expected to fail
            }

            return isCleanState && operationsFailAfterCleanup;
          } catch (error) {
            // Clean up on error
            manager.clearKeypair();
            return false;
          }
        }
      ),
      { 
        numRuns: 30,
        verbose: true,
      }
    );
  });

  /**
   * Property 6: Device ID Format Consistency
   * For any generated device ID, it should always conform to UUID format standards
   * and be suitable for use as a unique device identifier.
   */
  test('Property 6: Device ID Format Consistency - all device IDs follow UUID format', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 20 }), // Number of device IDs to generate
        async (numDeviceIds: number) => {
          const deviceIds: string[] = [];
          const managers: WebCryptoDeviceKeypairManager[] = [];

          try {
            // Generate multiple device IDs
            for (let i = 0; i < numDeviceIds; i++) {
              const manager = new WebCryptoDeviceKeypairManager();
              const keypair = await manager.generateKeypair();
              
              deviceIds.push(keypair.deviceId);
              managers.push(manager);
            }

            // Verify all device IDs are valid UUIDs
            const allValidFormat = deviceIds.every(id => 
              DeviceKeypairUtils.isValidDeviceId(id)
            );

            // Verify all device IDs are unique
            const uniqueIds = new Set(deviceIds);
            const allUnique = uniqueIds.size === deviceIds.length;

            // Verify device IDs have correct length (UUID format)
            const correctLength = deviceIds.every(id => id.length === 36);

            // Verify device IDs contain correct separators
            const correctSeparators = deviceIds.every(id => 
              id[8] === '-' && id[13] === '-' && id[18] === '-' && id[23] === '-'
            );

            return allValidFormat && allUnique && correctLength && correctSeparators;
          } catch (error) {
            return false;
          } finally {
            // Clean up all managers
            managers.forEach(manager => manager.clearKeypair());
          }
        }
      ),
      { 
        numRuns: 25,
        verbose: true,
      }
    );
  });
});