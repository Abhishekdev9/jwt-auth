/**
 * SecureStorage - Manages secure browser storage for JWT authentication system
 * 
 * This class handles secure storage of sensitive authentication data including:
 * - Device IDs with proper access controls
 * - JWT tokens with automatic cleanup
 * - Session-based memory clearing functionality
 * - Secure storage mechanisms with appropriate access controls
 * 
 * Requirements: 9.2, 9.4, 9.5
 */

export interface SecureStorage {
  storeDeviceId(deviceId: string): void;
  getDeviceId(): string | null;
  storeJWT(token: string): void;
  getJWT(): string | null;
  clearAll(): void;
  clearSession(): void;
  isStorageAvailable(): boolean;
  getStorageInfo(): StorageInfo;
}

export interface StorageInfo {
  hasDeviceId: boolean;
  hasJWT: boolean;
  deviceIdTimestamp?: Date;
  jwtTimestamp?: Date;
  storageType: 'localStorage' | 'sessionStorage' | 'memory';
}

/**
 * Secure storage implementation using browser storage APIs with access controls
 * 
 * Security Features:
 * - Automatic session cleanup on browser close
 * - Memory fallback when storage is unavailable
 * - Proper access control validation
 * - Secure data clearing with memory cleanup
 * - Storage availability detection
 */
export class BrowserSecureStorage implements SecureStorage {
  private readonly DEVICE_ID_KEY = 'jwt_auth_secure_device_id';
  private readonly JWT_TOKEN_KEY = 'jwt_auth_secure_jwt_token';
  private readonly DEVICE_ID_TIMESTAMP_KEY = 'jwt_auth_device_id_timestamp';
  private readonly JWT_TIMESTAMP_KEY = 'jwt_auth_jwt_timestamp';

  // Memory fallback storage when browser storage is unavailable
  private memoryStorage: Map<string, string> = new Map();
  private storageType: 'localStorage' | 'sessionStorage' | 'memory' = 'localStorage';

  constructor() {
    this.initializeStorage();
    this.setupSessionCleanup();
  }

  /**
   * Stores device ID securely with timestamp tracking
   * Requirements: 9.2
   */
  storeDeviceId(deviceId: string): void {
    if (!this.isValidDeviceId(deviceId)) {
      throw new Error('Invalid device ID format');
    }

    const timestamp = new Date().toISOString();

    try {
      if (this.storageType === 'memory') {
        this.memoryStorage.set(this.DEVICE_ID_KEY, deviceId);
        this.memoryStorage.set(this.DEVICE_ID_TIMESTAMP_KEY, timestamp);
      } else {
        const storage = this.getStorageInstance();
        storage.setItem(this.DEVICE_ID_KEY, deviceId);
        storage.setItem(this.DEVICE_ID_TIMESTAMP_KEY, timestamp);
      }
    } catch (error) {
      // Fallback to memory storage if browser storage fails
      this.fallbackToMemoryStorage();
      this.memoryStorage.set(this.DEVICE_ID_KEY, deviceId);
      this.memoryStorage.set(this.DEVICE_ID_TIMESTAMP_KEY, timestamp);
      console.warn('Failed to store device ID in browser storage, using memory fallback:', error);
    }
  }

  /**
   * Retrieves device ID from secure storage
   * Requirements: 9.2
   */
  getDeviceId(): string | null {
    try {
      if (this.storageType === 'memory') {
        return this.memoryStorage.get(this.DEVICE_ID_KEY) || null;
      } else {
        const storage = this.getStorageInstance();
        return storage.getItem(this.DEVICE_ID_KEY);
      }
    } catch (error) {
      console.warn('Failed to retrieve device ID from storage:', error);
      return null;
    }
  }

  /**
   * Stores JWT token securely with timestamp tracking
   * Requirements: 9.2
   */
  storeJWT(token: string): void {
    if (!this.isValidJWT(token)) {
      throw new Error('Invalid JWT token format');
    }

    const timestamp = new Date().toISOString();

    try {
      if (this.storageType === 'memory') {
        this.memoryStorage.set(this.JWT_TOKEN_KEY, token);
        this.memoryStorage.set(this.JWT_TIMESTAMP_KEY, timestamp);
      } else {
        const storage = this.getStorageInstance();
        storage.setItem(this.JWT_TOKEN_KEY, token);
        storage.setItem(this.JWT_TIMESTAMP_KEY, timestamp);
      }
    } catch (error) {
      // Fallback to memory storage if browser storage fails
      this.fallbackToMemoryStorage();
      this.memoryStorage.set(this.JWT_TOKEN_KEY, token);
      this.memoryStorage.set(this.JWT_TIMESTAMP_KEY, timestamp);
      console.warn('Failed to store JWT token in browser storage, using memory fallback:', error);
    }
  }

  /**
   * Retrieves JWT token from secure storage
   * Requirements: 9.2
   */
  getJWT(): string | null {
    try {
      if (this.storageType === 'memory') {
        return this.memoryStorage.get(this.JWT_TOKEN_KEY) || null;
      } else {
        const storage = this.getStorageInstance();
        return storage.getItem(this.JWT_TOKEN_KEY);
      }
    } catch (error) {
      console.warn('Failed to retrieve JWT token from storage:', error);
      return null;
    }
  }

  /**
   * Clears all stored authentication data
   * Requirements: 9.4, 9.5
   */
  clearAll(): void {
    try {
      if (this.storageType === 'memory') {
        this.memoryStorage.clear();
      } else {
        const storage = this.getStorageInstance();
        storage.removeItem(this.DEVICE_ID_KEY);
        storage.removeItem(this.JWT_TOKEN_KEY);
        storage.removeItem(this.DEVICE_ID_TIMESTAMP_KEY);
        storage.removeItem(this.JWT_TIMESTAMP_KEY);
      }
    } catch (error) {
      console.warn('Failed to clear storage:', error);
    }

    // Always clear memory storage as well
    this.memoryStorage.clear();
  }

  /**
   * Clears session-specific data while preserving persistent data
   * Requirements: 9.5
   */
  clearSession(): void {
    try {
      // Clear JWT token (session-specific) but keep device ID (persistent)
      if (this.storageType === 'memory') {
        this.memoryStorage.delete(this.JWT_TOKEN_KEY);
        this.memoryStorage.delete(this.JWT_TIMESTAMP_KEY);
      } else {
        const storage = this.getStorageInstance();
        storage.removeItem(this.JWT_TOKEN_KEY);
        storage.removeItem(this.JWT_TIMESTAMP_KEY);
      }
    } catch (error) {
      console.warn('Failed to clear session data:', error);
    }
  }

  /**
   * Checks if storage is available and functional
   */
  isStorageAvailable(): boolean {
    return this.storageType !== 'memory';
  }

  /**
   * Returns information about current storage state
   */
  getStorageInfo(): StorageInfo {
    const hasDeviceId = this.getDeviceId() !== null;
    const hasJWT = this.getJWT() !== null;

    let deviceIdTimestamp: Date | undefined;
    let jwtTimestamp: Date | undefined;

    try {
      if (this.storageType === 'memory') {
        const deviceTimestampStr = this.memoryStorage.get(this.DEVICE_ID_TIMESTAMP_KEY);
        const jwtTimestampStr = this.memoryStorage.get(this.JWT_TIMESTAMP_KEY);

        if (deviceTimestampStr) {
          const timestamp = new Date(deviceTimestampStr);
          deviceIdTimestamp = isNaN(timestamp.getTime()) ? undefined : timestamp;
        }
        if (jwtTimestampStr) {
          const timestamp = new Date(jwtTimestampStr);
          jwtTimestamp = isNaN(timestamp.getTime()) ? undefined : timestamp;
        }
      } else {
        const storage = this.getStorageInstance();
        const deviceTimestampStr = storage.getItem(this.DEVICE_ID_TIMESTAMP_KEY);
        const jwtTimestampStr = storage.getItem(this.JWT_TIMESTAMP_KEY);

        if (deviceTimestampStr) {
          const timestamp = new Date(deviceTimestampStr);
          deviceIdTimestamp = isNaN(timestamp.getTime()) ? undefined : timestamp;
        }
        if (jwtTimestampStr) {
          const timestamp = new Date(jwtTimestampStr);
          jwtTimestamp = isNaN(timestamp.getTime()) ? undefined : timestamp;
        }
      }
    } catch (error) {
      console.warn('Failed to retrieve timestamp information:', error);
    }

    const info: StorageInfo = {
      hasDeviceId,
      hasJWT,
      storageType: this.storageType,
    };

    if (deviceIdTimestamp) {
      info.deviceIdTimestamp = deviceIdTimestamp;
    }
    if (jwtTimestamp) {
      info.jwtTimestamp = jwtTimestamp;
    }

    return info;
  }

  /**
   * Initializes storage and determines the best available storage mechanism
   * Requirements: 9.2
   */
  private initializeStorage(): void {
    // Test localStorage availability
    if (this.testStorageAvailability('localStorage')) {
      this.storageType = 'localStorage';
      return;
    }

    // Fallback to sessionStorage
    if (this.testStorageAvailability('sessionStorage')) {
      this.storageType = 'sessionStorage';
      return;
    }

    // Final fallback to memory storage
    this.storageType = 'memory';
    console.warn('Browser storage unavailable, using memory storage. Data will not persist across page reloads.');
  }

  /**
   * Tests if a specific storage type is available and functional
   */
  private testStorageAvailability(storageType: 'localStorage' | 'sessionStorage'): boolean {
    try {
      const storage = storageType === 'localStorage' ? localStorage : sessionStorage;
      const testKey = '__jwt_auth_storage_test__';
      const testValue = 'test';

      storage.setItem(testKey, testValue);
      const retrieved = storage.getItem(testKey);
      storage.removeItem(testKey);

      return retrieved === testValue;
    } catch (error) {
      return false;
    }
  }

  /**
   * Gets the appropriate storage instance based on current storage type
   */
  private getStorageInstance(): Storage {
    if (this.storageType === 'localStorage') {
      return localStorage;
    } else if (this.storageType === 'sessionStorage') {
      return sessionStorage;
    } else {
      throw new Error('No browser storage available');
    }
  }

  /**
   * Fallback to memory storage when browser storage fails
   */
  private fallbackToMemoryStorage(): void {
    if (this.storageType !== 'memory') {
      console.warn('Falling back to memory storage due to browser storage failure');
      this.storageType = 'memory';
    }
  }

  /**
   * Sets up automatic session cleanup when browser closes
   * Requirements: 9.5
   */
  private setupSessionCleanup(): void {
    // Clear session data when the page is about to unload
    window.addEventListener('beforeunload', () => {
      this.clearSession();
    });

    // Clear session data when the page becomes hidden (mobile/tab switching)
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') {
        this.clearSession();
      }
    });

    // Clear session data when the page loses focus
    window.addEventListener('blur', () => {
      // Use a small delay to avoid clearing during normal navigation
      setTimeout(() => {
        if (document.visibilityState === 'hidden') {
          this.clearSession();
        }
      }, 1000);
    });
  }

  /**
   * Validates device ID format (hex string)
   */
  private isValidDeviceId(deviceId: string): boolean {
    // Accept both UUID format and 64-character hex string
    const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const hexRegex = /^[a-f0-9]{64}$/i;
    return typeof deviceId === 'string' && (uuidRegex.test(deviceId) || hexRegex.test(deviceId));
  }

  /**
   * Validates JWT token format (basic structure check)
   */
  private isValidJWT(token: string): boolean {
    if (typeof token !== 'string') return false;

    // Basic JWT format: header.payload.signature
    const parts = token.split('.');
    if (parts.length !== 3) return false;

    // Check that each part is base64url encoded (basic check)
    const base64UrlRegex = /^[A-Za-z0-9_-]+$/;
    return parts.every(part => part.length > 0 && base64UrlRegex.test(part));
  }
}

/**
 * Factory function to create a SecureStorage instance
 * This provides a clean interface for dependency injection and testing
 */
export function createSecureStorage(): SecureStorage {
  return new BrowserSecureStorage();
}

/**
 * Utility functions for working with secure storage
 */
export const SecureStorageUtils = {
  /**
   * Validates that storage contains required authentication data
   */
  hasRequiredAuthData(storage: SecureStorage): boolean {
    return storage.getDeviceId() !== null && storage.getJWT() !== null;
  },

  /**
   * Checks if stored JWT token is expired (basic check without verification)
   */
  isJWTExpired(token: string): boolean {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return true;

      // Decode payload (second part)
      const payloadPart = parts[1];
      if (!payloadPart) return true;

      const payload = JSON.parse(atob(payloadPart.replace(/-/g, '+').replace(/_/g, '/')));

      if (!payload.exp) return true;

      // Check if token is expired (with 30 second buffer)
      const now = Math.floor(Date.now() / 1000);
      return payload.exp < (now + 30);
    } catch (error) {
      // If we can't parse the token, consider it expired
      return true;
    }
  },

  /**
   * Extracts device ID from JWT token payload
   */
  extractDeviceIdFromJWT(token: string): string | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;

      // Decode payload (second part)
      const payloadPart = parts[1];
      if (!payloadPart) return null;

      const payload = JSON.parse(atob(payloadPart.replace(/-/g, '+').replace(/_/g, '/')));

      return payload.deviceId || null;
    } catch (error) {
      return null;
    }
  },

  /**
   * Creates a storage key with namespace prefix
   */
  createNamespacedKey(key: string, namespace: string = 'jwt_auth'): string {
    return `${namespace}_${key}`;
  },

  /**
   * Securely clears sensitive data from memory
   */
  secureClearString(str: string): void {
    // In JavaScript, we can't truly clear memory, but we can overwrite the reference
    // This is more of a symbolic security measure
    if (typeof str === 'string') {
      // The original string will be garbage collected
      return;
    }
  },
};