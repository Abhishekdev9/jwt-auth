/**
 * RequestSigner - Creates cryptographic signatures for request authentication
 * 
 * This class handles:
 * - Device signature creation (challenge + timestamp + nonce)
 * - Payload signature functionality
 * - Authentication header generation
 * - Integration with DeviceKeypairManager for signing operations
 * 
 * Requirements: 3.1, 3.2
 */

import { DeviceKeypairManager } from './DeviceKeypairManager';

export interface RequestSignatures {
  deviceSignature: string;
  payloadSignature: string;
  timestamp: number;
  nonce: string;
  challenge: string;
}

export interface AuthHeaders {
  'X-Device-Signature': string;
  'X-Payload-Signature': string;
  'X-Timestamp': string;
  'X-Nonce': string;
  'X-Challenge': string;
  'Authorization': string; // JWT Bearer token
}

export interface ChallengeData {
  challenge: string;
  nonce: string;
  expiresAt: Date;
  serverTimestamp: Date;
}

export interface RequestSigner {
  signChallenge(challenge: string, timestamp: number, nonce: string): Promise<string>;
  signPayload(payload: any): Promise<string>;
  createAuthHeaders(signatures: RequestSignatures, jwtToken: string): AuthHeaders;
  signRequest(challengeData: ChallengeData, payload: any, jwtToken: string): Promise<AuthHeaders>;
  validateChallengeData(challengeData: ChallengeData): boolean;
  getDeviceId(): string | null;
  isReady(): boolean;
}

/**
 * Implementation of RequestSigner using Web Crypto API and DeviceKeypairManager
 * 
 * Security Features:
 * - Device signature combines challenge + timestamp + nonce for replay protection
 * - Payload signature ensures request integrity
 * - All signatures use ECDSA P-256 with SHA-256
 * - Proper data encoding for consistent signature generation
 */
export class WebCryptoRequestSigner implements RequestSigner {
  private readonly keypairManager: DeviceKeypairManager;

  constructor(keypairManager: DeviceKeypairManager) {
    this.keypairManager = keypairManager;
  }

  /**
   * Creates a device signature of challenge + timestamp + nonce
   * Requirement 3.1: Device signature creation for authentication
   */
  async signChallenge(challenge: string, timestamp: number, nonce: string): Promise<string> {
    if (!this.keypairManager.isKeypairValid()) {
      throw new Error('No valid keypair available. Generate a keypair first.');
    }

    try {
      // Create the data to sign: challenge + timestamp + nonce
      const dataToSign = this.createChallengeSignatureData(challenge, timestamp, nonce);

      // Convert to ArrayBuffer for signing
      const dataBuffer = new TextEncoder().encode(dataToSign).buffer;

      // Sign the data using the device private key
      const signatureBuffer = await this.keypairManager.signData(dataBuffer);

      // Convert signature to base64url for transmission
      return this.arrayBufferToBase64Url(signatureBuffer);
    } catch (error) {
      throw new Error(`Failed to sign challenge: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Creates a payload signature of the request body
   * Requirement 3.2: Payload signature for request integrity
   */
  async signPayload(payload: any): Promise<string> {
    if (!this.keypairManager.isKeypairValid()) {
      throw new Error('No valid keypair available. Generate a keypair first.');
    }

    try {
      // Serialize payload consistently for signing
      const payloadString = this.serializePayload(payload);

      // Convert to ArrayBuffer for signing
      const payloadBuffer = new TextEncoder().encode(payloadString).buffer;

      // Sign the payload using the device private key
      const signatureBuffer = await this.keypairManager.signData(payloadBuffer);

      // Convert signature to base64url for transmission
      return this.arrayBufferToBase64Url(signatureBuffer);
    } catch (error) {
      throw new Error(`Failed to sign payload: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Creates authentication headers from signatures and JWT token
   * Combines all authentication components into HTTP headers
   */
  createAuthHeaders(signatures: RequestSignatures, jwtToken: string): AuthHeaders {
    return {
      'X-Device-Signature': signatures.deviceSignature,
      'X-Payload-Signature': signatures.payloadSignature,
      'X-Timestamp': signatures.timestamp.toString(),
      'X-Nonce': signatures.nonce,
      'X-Challenge': signatures.challenge,
      'Authorization': `Bearer ${jwtToken}`
    };
  }

  /**
   * Complete request signing workflow
   * Creates both device and payload signatures and returns auth headers
   */
  async signRequest(challengeData: ChallengeData, payload: any, jwtToken: string): Promise<AuthHeaders> {
    // Generate current timestamp for the request
    const timestamp = Date.now();

    // Validate challenge hasn't expired
    if (new Date() > challengeData.expiresAt) {
      throw new Error('Challenge has expired. Request a new challenge.');
    }

    console.log('🔐 Signing request with:');
    console.log('  Challenge:', challengeData.challenge.substring(0, 20) + '...');
    console.log('  Nonce FULL:', challengeData.nonce);
    console.log('  Nonce length:', challengeData.nonce ? challengeData.nonce.length : 0);
    console.log('  Nonce type:', typeof challengeData.nonce);
    console.log('  Nonce is hex?:', /^[a-f0-9]+$/i.test(challengeData.nonce || ''));
    console.log('  Timestamp:', timestamp);

    try {
      // Create device signature (challenge + timestamp + nonce)
      const deviceSignature = await this.signChallenge(
        challengeData.challenge,
        timestamp,
        challengeData.nonce
      );

      // Create payload signature
      const payloadSignature = await this.signPayload(payload);

      // Create request signatures object
      const signatures: RequestSignatures = {
        deviceSignature,
        payloadSignature,
        timestamp,
        nonce: challengeData.nonce,
        challenge: challengeData.challenge
      };

      // Generate authentication headers
      return this.createAuthHeaders(signatures, jwtToken);
    } catch (error) {
      throw new Error(`Failed to sign request: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Creates the data string for challenge signature
   * Format: challenge + timestamp + nonce (concatenated)
   */
  private createChallengeSignatureData(challenge: string, timestamp: number, nonce: string): string {
    // Concatenate challenge + timestamp + nonce for device signature
    // This format ensures replay protection through timestamp and nonce uniqueness
    return `${challenge}${timestamp}${nonce}`;
  }

  /**
   * Serializes payload consistently for signature generation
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
   * Converts ArrayBuffer to base64url string for HTTP transmission
   * Uses URL-safe base64 encoding without padding
   */
  private arrayBufferToBase64Url(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
    return btoa(binary)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }

  /**
   * Validates that required challenge data is present and valid
   */
  validateChallengeData(challengeData: ChallengeData): boolean {
    return !!(
      challengeData.challenge &&
      challengeData.nonce &&
      challengeData.expiresAt &&
      challengeData.serverTimestamp &&
      typeof challengeData.challenge === 'string' &&
      typeof challengeData.nonce === 'string' &&
      challengeData.expiresAt instanceof Date &&
      challengeData.serverTimestamp instanceof Date
    );
  }

  /**
   * Gets the device ID from the keypair manager
   */
  getDeviceId(): string | null {
    return this.keypairManager.getDeviceId();
  }

  /**
   * Checks if the signer is ready to sign requests
   */
  isReady(): boolean {
    return this.keypairManager.isKeypairValid();
  }
}

/**
 * Factory function to create a RequestSigner instance
 * This provides a clean interface for dependency injection and testing
 */
export function createRequestSigner(keypairManager: DeviceKeypairManager): RequestSigner {
  return new WebCryptoRequestSigner(keypairManager);
}

/**
 * Utility functions for working with request signatures
 */
export const RequestSignerUtils = {
  /**
   * Validates that a signature has the correct base64url format
   */
  isValidSignatureFormat(signature: string): boolean {
    // Base64url pattern: only A-Z, a-z, 0-9, -, _ characters
    const base64urlPattern = /^[A-Za-z0-9_-]+$/;
    return base64urlPattern.test(signature) && signature.length > 0;
  },

  /**
   * Validates that a timestamp is within acceptable range
   */
  isValidTimestamp(timestamp: number, toleranceMs: number = 30000): boolean {
    const now = Date.now();
    const diff = Math.abs(now - timestamp);
    return diff <= toleranceMs;
  },

  /**
   * Validates that a nonce has the correct format (hex string)
   */
  isValidNonceFormat(nonce: string): boolean {
    // Nonce should be a hex string of specific length (64 characters for 32 bytes)
    const hexPattern = /^[a-f0-9]{64}$/i;
    return hexPattern.test(nonce) && nonce.length === 64;
  },

  /**
   * Validates that a challenge has the correct format (hex string)
   */
  isValidChallengeFormat(challenge: string): boolean {
    // Challenge should be a hex string of specific length (64 characters for 32 bytes)
    const hexPattern = /^[a-f0-9]{64}$/i;
    return hexPattern.test(challenge) && challenge.length === 64;
  },

  /**
   * Creates a mock challenge data for testing
   */
  createMockChallengeData(overrides: Partial<ChallengeData> = {}): ChallengeData {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 30000); // 30 seconds from now

    return {
      challenge: 'a'.repeat(64), // Mock 64-character hex string
      nonce: 'b'.repeat(64), // Mock 64-character hex string
      expiresAt,
      serverTimestamp: now,
      ...overrides
    };
  },

  /**
   * Validates complete auth headers structure
   */
  validateAuthHeaders(headers: AuthHeaders): boolean {
    const requiredHeaders = [
      'X-Device-Signature',
      'X-Payload-Signature',
      'X-Timestamp',
      'X-Nonce',
      'X-Challenge',
      'Authorization'
    ];

    return requiredHeaders.every(header =>
      header in headers &&
      typeof headers[header as keyof AuthHeaders] === 'string' &&
      headers[header as keyof AuthHeaders].length > 0
    );
  }
};