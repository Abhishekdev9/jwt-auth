/**
 * SignatureVerifier - Verifies cryptographic signatures using stored device public keys
 * 
 * This class handles:
 * - Device signature verification using stored public keys
 * - Payload signature verification functionality
 * - Device public key storage and retrieval
 * - Integration with DeviceKeyStorage for key management
 * 
 * Requirements: 3.3, 3.4, 3.5, 10.2, 10.4
 */

import { webcrypto } from 'crypto';
import { DeviceKeyStorage } from '../storage/DeviceKeyStorage.js';

export interface SignatureVerificationResult {
  isValid: boolean;
  deviceId: string;
  error?: string;
}

export interface DeviceSignatureData {
  challenge: string;
  timestamp: number;
  nonce: string;
}

export interface SignatureVerifier {
  verifyDeviceSignature(
    signature: string,
    data: DeviceSignatureData,
    deviceId: string
  ): Promise<boolean>;

  verifyPayloadSignature(
    signature: string,
    payload: any,
    deviceId: string
  ): Promise<boolean>;

  getDevicePublicKey(deviceId: string): Promise<any>; // CryptoKey
  importPublicKeyFromPEM(pemKey: string): Promise<any>; // CryptoKey
  verifySignatureWithKey(
    signature: string,
    data: ArrayBuffer,
    publicKey: any // CryptoKey
  ): Promise<boolean>;
}

/**
 * Implementation of SignatureVerifier using Web Crypto API and DeviceKeyStorage
 * 
 * Security Features:
 * - ECDSA P-256 signature verification with SHA-256
 * - Base64url signature decoding for HTTP transmission
 * - Device public key correlation from storage
 * - Comprehensive error handling and logging
 */
export class WebCryptoSignatureVerifier implements SignatureVerifier {
  private readonly deviceKeyStorage: DeviceKeyStorage;
  private readonly publicKeyCache: Map<string, any> = new Map(); // CryptoKey cache

  constructor(deviceKeyStorage?: DeviceKeyStorage) {
    this.deviceKeyStorage = deviceKeyStorage || new DeviceKeyStorage();
  }

  /**
   * Verifies a device signature using the stored device public key
   * Requirements: 3.3, 10.2
   */
  async verifyDeviceSignature(
    signature: string,
    data: DeviceSignatureData,
    deviceId: string
  ): Promise<boolean> {
    try {
      // Get the device public key
      const publicKey = await this.getDevicePublicKey(deviceId);

      // Create the same data format that was signed on the frontend
      const signatureData = this.createDeviceSignatureData(data.challenge, data.timestamp, data.nonce);

      // Convert to ArrayBuffer for verification
      const dataBuffer = new TextEncoder().encode(signatureData).buffer;

      // Verify the signature
      return await this.verifySignatureWithKey(signature, dataBuffer, publicKey);
    } catch (error) {
      console.error(`Device signature verification failed for device ${deviceId}:`, error);
      return false;
    }
  }

  /**
   * Verifies a payload signature using the stored device public key
   * Requirements: 3.4, 10.2
   */
  async verifyPayloadSignature(
    signature: string,
    payload: any,
    deviceId: string
  ): Promise<boolean> {
    try {
      // Get the device public key
      const publicKey = await this.getDevicePublicKey(deviceId);

      // Serialize payload using the same method as frontend
      const payloadString = this.serializePayload(payload);

      // Convert to ArrayBuffer for verification
      const payloadBuffer = new TextEncoder().encode(payloadString).buffer;

      // Verify the signature
      return await this.verifySignatureWithKey(signature, payloadBuffer, publicKey);
    } catch (error) {
      console.error(`Payload signature verification failed for device ${deviceId}:`, error);
      return false;
    }
  }

  /**
   * Retrieves and imports the device public key from storage
   * Requirements: 10.2, 10.4
   */
  async getDevicePublicKey(deviceId: string): Promise<any> { // CryptoKey
    // Check cache first for performance
    if (this.publicKeyCache.has(deviceId)) {
      return this.publicKeyCache.get(deviceId)!;
    }

    // Retrieve device registration from storage
    const deviceRegistration = await this.deviceKeyStorage.get(deviceId);
    if (!deviceRegistration) {
      throw new Error(`Device not found: ${deviceId}`);
    }

    if (!deviceRegistration.isActive) {
      throw new Error(`Device is inactive: ${deviceId}`);
    }

    // Import the public key from PEM format
    const publicKey = await this.importPublicKeyFromPEM(deviceRegistration.publicKey);

    // Cache the imported key for performance
    this.publicKeyCache.set(deviceId, publicKey);

    // Update last used timestamp
    await this.deviceKeyStorage.updateLastUsed(deviceId);

    return publicKey;
  }

  /**
   * Imports a public key from PEM format string
   * Requirements: 10.4
   */
  async importPublicKeyFromPEM(pemKey: string): Promise<any> { // CryptoKey
    try {
      // Remove PEM headers and whitespace
      const pemHeader = '-----BEGIN PUBLIC KEY-----';
      const pemFooter = '-----END PUBLIC KEY-----';
      const pemContents = pemKey
        .replace(pemHeader, '')
        .replace(pemFooter, '')
        .replace(/\s/g, '');

      // Convert base64 to ArrayBuffer
      const binaryDer = atob(pemContents);
      const keyBuffer = new ArrayBuffer(binaryDer.length);
      const keyArray = new Uint8Array(keyBuffer);
      for (let i = 0; i < binaryDer.length; i++) {
        keyArray[i] = binaryDer.charCodeAt(i);
      }

      // Import the key using Web Crypto API
      const publicKey = await webcrypto.subtle.importKey(
        'spki', // SubjectPublicKeyInfo format
        keyBuffer,
        {
          name: 'ECDSA',
          namedCurve: 'P-256',
        },
        false, // Not extractable
        ['verify'] // Only for verification
      );

      return publicKey;
    } catch (error) {
      throw new Error(`Failed to import public key from PEM: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Verifies a signature using a CryptoKey
   * Requirements: 3.5
   */
  async verifySignatureWithKey(
    signature: string,
    data: ArrayBuffer,
    publicKey: any // CryptoKey
  ): Promise<boolean> {
    try {
      // Convert base64url signature to ArrayBuffer
      const signatureBuffer = this.base64UrlToArrayBuffer(signature);

      // Verify the signature using ECDSA P-256 with SHA-256
      const isValid = await webcrypto.subtle.verify(
        {
          name: 'ECDSA',
          hash: 'SHA-256',
        },
        publicKey,
        signatureBuffer,
        data
      );

      return isValid;
    } catch (error) {
      console.error('Signature verification error:', error);
      return false;
    }
  }

  /**
   * Creates the device signature data string (same format as frontend)
   * Format: challenge + timestamp + nonce (concatenated)
   */
  private createDeviceSignatureData(challenge: string, timestamp: number, nonce: string): string {
    return `${challenge}${timestamp}${nonce}`;
  }

  /**
   * Serializes payload consistently for signature verification (same as frontend)
   * Uses JSON.stringify with sorted keys for deterministic output
   */
  private serializePayload(payload: any): string {
    if (payload === null || payload === undefined) {
      return '';
    }

    if (typeof payload === 'string') {
      return payload;
    }

    if (typeof payload === 'object') {
      // Use JSON.stringify with sorted keys for consistent serialization
      return JSON.stringify(payload, Object.keys(payload).sort());
    }

    // For primitive types, convert to string
    return String(payload);
  }

  /**
   * Converts base64url string to ArrayBuffer for signature verification
   */
  private base64UrlToArrayBuffer(base64url: string): ArrayBuffer {
    // Convert base64url to base64
    const base64 = base64url
      .replace(/-/g, '+')
      .replace(/_/g, '/');

    // Add padding if needed
    const padding = '='.repeat((4 - (base64.length % 4)) % 4);
    const paddedBase64 = base64 + padding;

    // Convert to binary string
    const binaryString = atob(paddedBase64);

    // Convert to ArrayBuffer
    const buffer = new ArrayBuffer(binaryString.length);
    const view = new Uint8Array(buffer);
    for (let i = 0; i < binaryString.length; i++) {
      view[i] = binaryString.charCodeAt(i);
    }

    return buffer;
  }

  /**
   * Validates signature format (base64url)
   */
  isValidSignatureFormat(signature: string): boolean {
    // Base64url pattern: only A-Z, a-z, 0-9, -, _ characters
    const base64urlPattern = /^[A-Za-z0-9_-]+$/;
    return base64urlPattern.test(signature) && signature.length > 0;
  }

  /**
   * Clears the public key cache
   */
  clearCache(): void {
    this.publicKeyCache.clear();
  }

  /**
   * Gets cache statistics for monitoring
   */
  getCacheStats(): { size: number; keys: string[] } {
    return {
      size: this.publicKeyCache.size,
      keys: Array.from(this.publicKeyCache.keys())
    };
  }

  /**
   * Removes a specific device key from cache (useful after key rotation)
   */
  evictFromCache(deviceId: string): boolean {
    return this.publicKeyCache.delete(deviceId);
  }

  /**
   * Verifies both device and payload signatures in one operation
   * This is the primary method for complete signature verification
   * For GET requests without payload, payloadSignature can be empty string
   */
  async verifyRequestSignatures(
    deviceSignature: string,
    payloadSignature: string,
    deviceSignatureData: DeviceSignatureData,
    payload: any,
    deviceId: string
  ): Promise<SignatureVerificationResult> {
    try {
      // Verify device signature
      const deviceSignatureValid = await this.verifyDeviceSignature(
        deviceSignature,
        deviceSignatureData,
        deviceId
      );

      if (!deviceSignatureValid) {
        return {
          isValid: false,
          deviceId,
          error: 'Device signature verification failed'
        };
      }

      // Verify payload signature only if payload exists and signature is provided
      // For GET requests, payload is typically null/undefined and signature is empty
      const hasPayload = payload !== null && payload !== undefined && Object.keys(payload || {}).length > 0;
      const hasPayloadSignature = payloadSignature && payloadSignature.length > 0;

      if (hasPayload || hasPayloadSignature) {
        const payloadSignatureValid = await this.verifyPayloadSignature(
          payloadSignature,
          payload,
          deviceId
        );

        if (!payloadSignatureValid) {
          return {
            isValid: false,
            deviceId,
            error: 'Payload signature verification failed'
          };
        }
      }

      return {
        isValid: true,
        deviceId
      };
    } catch (error) {
      return {
        isValid: false,
        deviceId,
        error: error instanceof Error ? error.message : 'Unknown verification error'
      };
    }
  }

  /**
   * Validates that all required signature components are present
   */
  validateSignatureComponents(
    deviceSignature: string,
    payloadSignature: string,
    challenge: string,
    timestamp: number,
    nonce: string
  ): { isValid: boolean; error?: string } {
    if (!this.isValidSignatureFormat(deviceSignature)) {
      return { isValid: false, error: 'Invalid device signature format' };
    }

    if (!this.isValidSignatureFormat(payloadSignature)) {
      return { isValid: false, error: 'Invalid payload signature format' };
    }

    if (!challenge || typeof challenge !== 'string' || challenge.length !== 64) {
      return { isValid: false, error: 'Invalid challenge format' };
    }

    if (!timestamp || typeof timestamp !== 'number' || timestamp <= 0) {
      return { isValid: false, error: 'Invalid timestamp' };
    }

    if (!nonce || typeof nonce !== 'string' || nonce.length !== 64) {
      return { isValid: false, error: 'Invalid nonce format' };
    }

    return { isValid: true };
  }
}

/**
 * Factory function to create a SignatureVerifier instance
 * This provides a clean interface for dependency injection and testing
 */
export function createSignatureVerifier(deviceKeyStorage?: DeviceKeyStorage): SignatureVerifier {
  return new WebCryptoSignatureVerifier(deviceKeyStorage);
}

/**
 * Utility functions for working with signatures
 */
export const SignatureVerifierUtils = {
  /**
   * Creates mock device signature data for testing
   */
  createMockDeviceSignatureData(overrides: Partial<DeviceSignatureData> = {}): DeviceSignatureData {
    return {
      challenge: 'a'.repeat(64), // Mock 64-character hex string
      timestamp: Date.now(),
      nonce: 'b'.repeat(64), // Mock 64-character hex string
      ...overrides
    };
  },

  /**
   * Validates that signature verification result has expected structure
   */
  isValidVerificationResult(result: SignatureVerificationResult): boolean {
    return (
      result !== null &&
      result !== undefined &&
      typeof result === 'object' &&
      typeof result.isValid === 'boolean' &&
      typeof result.deviceId === 'string' &&
      (result.error === undefined || typeof result.error === 'string')
    );
  },

  /**
   * Creates a mock PEM public key for testing (not cryptographically valid)
   */
  createMockPEMPublicKey(): string {
    return `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMockPublicKeyDataForTestingPurposes
OnlyThisIsNotACryptographicallyValidKeyButHasCorrectPEMFormat123456789
-----END PUBLIC KEY-----`;
  }
};