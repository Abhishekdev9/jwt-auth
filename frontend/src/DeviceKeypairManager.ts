/**
 * DeviceKeypairManager - Manages cryptographic keypairs for device authentication
 * 
 * Responsibilities:
 * - Generate ECDSA P-256 keypairs using Web Crypto API
 * - Secure storage using non-extractable CryptoKey objects
 * - Key rotation with proper cleanup
 * - Device ID generation and management
 */

export interface DeviceKeypair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  deviceId: string;
  createdAt: Date;
}

export interface KeyRotationRecord {
  oldKeyFingerprint: string;
  newKeyFingerprint: string;
  rotatedAt: Date;
  reason: string;
}

export interface DeviceKeypairManager {
  generateKeypair(): Promise<DeviceKeypair>;
  rotateKeypair(reason?: string): Promise<DeviceKeypair>;
  getPublicKey(): Promise<CryptoKey>;
  getDeviceId(): string | null;
  signData(data: ArrayBuffer): Promise<ArrayBuffer>;
  clearKeypair(): void;
  isKeypairValid(): boolean;
  getKeyRotationHistory(): KeyRotationRecord[];
}

/**
 * Web Crypto implementation of DeviceKeypairManager
 */
export class WebCryptoDeviceKeypairManager implements DeviceKeypairManager {
  private currentKeypair: DeviceKeypair | null = null;
  private rotationHistory: KeyRotationRecord[] = [];
  private readonly STORAGE_KEY_DEVICE_ID = 'jwt_auth_device_id';
  private readonly STORAGE_KEY_ROTATION_HISTORY = 'jwt_auth_rotation_history';

  constructor() {
    this.loadDeviceIdFromStorage();
    this.loadRotationHistoryFromStorage();
  }

  /**
   * Generates a new ECDSA P-256 keypair
   */
  async generateKeypair(): Promise<DeviceKeypair> {
    try {
      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false, // Non-extractable for security
        ['sign', 'verify']
      );

      const deviceId = this.generateDeviceId();
      const keypair: DeviceKeypair = {
        publicKey: keyPair.publicKey,
        privateKey: keyPair.privateKey,
        deviceId,
        createdAt: new Date(),
      };

      this.currentKeypair = keypair;
      this.storeDeviceIdSecurely(deviceId);

      return keypair;
    } catch (error) {
      throw new Error(`Failed to generate keypair: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Rotates the current keypair
   */
  async rotateKeypair(reason: string = 'Manual rotation'): Promise<DeviceKeypair> {
    const oldKeyFingerprint = this.currentKeypair
      ? await this.generateKeyFingerprint(this.currentKeypair.publicKey)
      : 'none';

    const newKeypair = await this.generateKeypair();
    const newKeyFingerprint = await this.generateKeyFingerprint(newKeypair.publicKey);

    this.rotationHistory.push({
      oldKeyFingerprint,
      newKeyFingerprint,
      rotatedAt: new Date(),
      reason,
    });

    this.storeRotationHistorySecurely();
    return newKeypair;
  }

  /**
   * Returns the current public key
   */
  async getPublicKey(): Promise<CryptoKey> {
    if (!this.currentKeypair) {
      throw new Error('No keypair available. Generate a keypair first.');
    }
    return this.currentKeypair.publicKey;
  }

  /**
   * Returns the current device ID
   */
  getDeviceId(): string | null {
    return this.currentKeypair?.deviceId || null;
  }

  /**
   * Signs data using the current private key
   */
  async signData(data: ArrayBuffer): Promise<ArrayBuffer> {
    if (!this.currentKeypair) {
      throw new Error('No keypair available. Generate a keypair first.');
    }

    try {
      return await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        this.currentKeypair.privateKey,
        data
      );
    } catch (error) {
      throw new Error(`Failed to sign data: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Clears the current keypair and storage
   */
  clearKeypair(): void {
    this.currentKeypair = null;
    this.rotationHistory = [];

    try {
      localStorage.removeItem(this.STORAGE_KEY_DEVICE_ID);
      localStorage.removeItem(this.STORAGE_KEY_ROTATION_HISTORY);
    } catch (error) {
      console.warn('Failed to clear storage:', error);
    }
  }

  /**
   * Checks if the current keypair is valid
   */
  isKeypairValid(): boolean {
    return this.currentKeypair !== null &&
      this.currentKeypair.publicKey !== null &&
      this.currentKeypair.privateKey !== null &&
      this.currentKeypair.deviceId !== null;
  }

  /**
   * Returns the key rotation history
   */
  getKeyRotationHistory(): KeyRotationRecord[] {
    return [...this.rotationHistory];
  }

  /**
   * Generates a cryptographically secure device ID
   */
  private generateDeviceId(): string {
    return crypto.randomUUID();
  }

  /**
   * Generates a fingerprint for a public key
   */
  private async generateKeyFingerprint(publicKey: CryptoKey): Promise<string> {
    try {
      const keyData = await crypto.subtle.exportKey('raw', publicKey);
      const hashBuffer = await crypto.subtle.digest('SHA-256', keyData);
      const hashArray = new Uint8Array(hashBuffer);
      return Array.from(hashArray, byte => byte.toString(16).padStart(2, '0')).join('');
    } catch (error) {
      return `fallback-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`;
    }
  }

  /**
   * Stores device ID in localStorage
   */
  private storeDeviceIdSecurely(deviceId: string): void {
    try {
      localStorage.setItem(this.STORAGE_KEY_DEVICE_ID, deviceId);
    } catch (error) {
      console.warn('Failed to store device ID:', error);
    }
  }

  /**
   * Loads device ID from localStorage
   */
  private loadDeviceIdFromStorage(): void {
    try {
      localStorage.getItem(this.STORAGE_KEY_DEVICE_ID);
      // Note: We only load the device ID, keypair must be regenerated for security
    } catch (error) {
      console.warn('Failed to load device ID:', error);
    }
  }

  /**
   * Stores rotation history in localStorage
   */
  private storeRotationHistorySecurely(): void {
    try {
      localStorage.setItem(this.STORAGE_KEY_ROTATION_HISTORY, JSON.stringify(this.rotationHistory));
    } catch (error) {
      console.warn('Failed to store rotation history:', error);
    }
  }

  /**
   * Loads rotation history from localStorage
   */
  private loadRotationHistoryFromStorage(): void {
    try {
      const storedHistory = localStorage.getItem(this.STORAGE_KEY_ROTATION_HISTORY);
      if (storedHistory) {
        this.rotationHistory = JSON.parse(storedHistory);
      }
    } catch (error) {
      console.warn('Failed to load rotation history:', error);
      this.rotationHistory = [];
    }
  }
}

/**
 * Factory function to create a DeviceKeypairManager instance
 */
export function createDeviceKeypairManager(): DeviceKeypairManager {
  return new WebCryptoDeviceKeypairManager();
}

/**
 * Utility functions for device keypairs
 */
export const DeviceKeypairUtils = {
  /**
   * Validates device ID format (UUID)
   */
  isValidDeviceId(deviceId: string): boolean {
    const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    return uuidRegex.test(deviceId);
  },

  /**
   * Validates CryptoKey for device authentication
   */
  isValidDeviceKey(key: CryptoKey, keyType: 'public' | 'private'): boolean {
    return key.type === keyType &&
      key.algorithm.name === 'ECDSA' &&
      (key.algorithm as EcKeyAlgorithm).namedCurve === 'P-256';
  },

  /**
   * Converts ArrayBuffer to base64url string
   */
  arrayBufferToBase64Url(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  },

  /**
   * Converts base64url string to ArrayBuffer
   */
  base64UrlToArrayBuffer(base64url: string): ArrayBuffer {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + (4 - base64.length % 4) % 4, '=');
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    return bytes.buffer;
  },
};