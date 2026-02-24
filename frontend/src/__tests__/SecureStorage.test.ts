/**
 * Unit tests for SecureStorage class
 * 
 * Tests cover:
 * - Device ID storage and retrieval
 * - JWT token storage and retrieval
 * - Storage cleanup and session management
 * - Storage availability and fallback mechanisms
 * - Access controls and validation
 * - Error handling and edge cases
 */

import { 
  BrowserSecureStorage, 
  createSecureStorage, 
  SecureStorageUtils,
  type SecureStorage
} from '../SecureStorage';

// Mock localStorage and sessionStorage for testing
const createMockStorage = (): Storage => {
  const store: Record<string, string> = {};
  return {
    getItem: jest.fn((key: string) => store[key] || null),
    setItem: jest.fn((key: string, value: string) => {
      store[key] = value;
    }),
    removeItem: jest.fn((key: string) => {
      delete store[key];
    }),
    clear: jest.fn(() => {
      Object.keys(store).forEach(key => delete store[key]);
    }),
    length: 0,
    key: jest.fn(() => null),
  };
};

describe('SecureStorage', () => {
  let secureStorage: SecureStorage;
  let mockLocalStorage: Storage;
  let mockSessionStorage: Storage;

  beforeEach(() => {
    // Create fresh mock storage for each test
    mockLocalStorage = createMockStorage();
    mockSessionStorage = createMockStorage();
    
    // Replace global storage objects
    Object.defineProperty(window, 'localStorage', {
      value: mockLocalStorage,
      writable: true,
    });
    Object.defineProperty(window, 'sessionStorage', {
      value: mockSessionStorage,
      writable: true,
    });

    // Create fresh instance for each test
    secureStorage = new BrowserSecureStorage();
  });

  afterEach(() => {
    jest.clearAllMocks();
  });

  describe('Device ID Management', () => {
    const validDeviceId = '12345678-1234-1234-1234-123456789abc';
    const invalidDeviceId = 'invalid-device-id';

    test('should store and retrieve device ID successfully', () => {
      secureStorage.storeDeviceId(validDeviceId);
      const retrieved = secureStorage.getDeviceId();
      
      expect(retrieved).toBe(validDeviceId);
      
      // Check if localStorage was called (if storage is available) or memory storage was used
      const storageInfo = secureStorage.getStorageInfo();
      if (storageInfo.storageType === 'localStorage') {
        expect(mockLocalStorage.setItem).toHaveBeenCalledWith(
          'jwt_auth_secure_device_id',
          validDeviceId
        );
      }
      // If memory storage is used, the data should still be retrievable
      expect(retrieved).toBe(validDeviceId);
    });

    test('should store and retrieve device ID with working localStorage', () => {
      // Create a new instance with properly working localStorage
      const workingLocalStorage = createMockStorage();
      Object.defineProperty(window, 'localStorage', {
        value: workingLocalStorage,
        writable: true,
      });

      const workingSecureStorage = new BrowserSecureStorage();
      
      workingSecureStorage.storeDeviceId(validDeviceId);
      const retrieved = workingSecureStorage.getDeviceId();
      
      expect(retrieved).toBe(validDeviceId);
      expect(workingLocalStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_secure_device_id',
        validDeviceId
      );
    });

    test('should store device ID timestamp when storing device ID', () => {
      const beforeStore = new Date();
      secureStorage.storeDeviceId(validDeviceId);
      const afterStore = new Date();

      expect(mockLocalStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_device_id_timestamp',
        expect.any(String)
      );

      // Verify timestamp is within reasonable range
      const timestampCall = (mockLocalStorage.setItem as jest.Mock).mock.calls.find(
        call => call[0] === 'jwt_auth_device_id_timestamp'
      );
      const storedTimestamp = new Date(timestampCall[1]);
      expect(storedTimestamp.getTime()).toBeGreaterThanOrEqual(beforeStore.getTime());
      expect(storedTimestamp.getTime()).toBeLessThanOrEqual(afterStore.getTime());
    });

    test('should throw error for invalid device ID format', () => {
      expect(() => {
        secureStorage.storeDeviceId(invalidDeviceId);
      }).toThrow('Invalid device ID format');
    });

    test('should return null when no device ID is stored', () => {
      const retrieved = secureStorage.getDeviceId();
      expect(retrieved).toBeNull();
    });

    test('should handle storage errors gracefully', () => {
      // Mock localStorage to throw an error
      (mockLocalStorage.setItem as jest.Mock).mockImplementation(() => {
        throw new Error('Storage quota exceeded');
      });

      // Should not throw, but should fallback to memory storage
      expect(() => {
        secureStorage.storeDeviceId(validDeviceId);
      }).not.toThrow();

      // Should still be able to retrieve the device ID from memory fallback
      const retrieved = secureStorage.getDeviceId();
      expect(retrieved).toBe(validDeviceId);
    });
  });

  describe('JWT Token Management', () => {
    const validJWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const invalidJWT = 'invalid.jwt';

    test('should store and retrieve JWT token successfully', () => {
      secureStorage.storeJWT(validJWT);
      const retrieved = secureStorage.getJWT();
      
      expect(retrieved).toBe(validJWT);
      expect(mockLocalStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_secure_jwt_token',
        validJWT
      );
    });

    test('should store JWT timestamp when storing token', () => {
      const beforeStore = new Date();
      secureStorage.storeJWT(validJWT);
      const afterStore = new Date();

      expect(mockLocalStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_jwt_timestamp',
        expect.any(String)
      );

      // Verify timestamp is within reasonable range
      const timestampCall = (mockLocalStorage.setItem as jest.Mock).mock.calls.find(
        call => call[0] === 'jwt_auth_jwt_timestamp'
      );
      const storedTimestamp = new Date(timestampCall[1]);
      expect(storedTimestamp.getTime()).toBeGreaterThanOrEqual(beforeStore.getTime());
      expect(storedTimestamp.getTime()).toBeLessThanOrEqual(afterStore.getTime());
    });

    test('should throw error for invalid JWT format', () => {
      expect(() => {
        secureStorage.storeJWT(invalidJWT);
      }).toThrow('Invalid JWT token format');
    });

    test('should return null when no JWT is stored', () => {
      const retrieved = secureStorage.getJWT();
      expect(retrieved).toBeNull();
    });

    test('should handle JWT storage errors gracefully', () => {
      // Mock localStorage to throw an error
      (mockLocalStorage.setItem as jest.Mock).mockImplementation(() => {
        throw new Error('Storage quota exceeded');
      });

      // Should not throw, but should fallback to memory storage
      expect(() => {
        secureStorage.storeJWT(validJWT);
      }).not.toThrow();

      // Should still be able to retrieve the JWT from memory fallback
      const retrieved = secureStorage.getJWT();
      expect(retrieved).toBe(validJWT);
    });
  });

  describe('Storage Cleanup', () => {
    const deviceId = '12345678-1234-1234-1234-123456789abc';
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

    beforeEach(() => {
      secureStorage.storeDeviceId(deviceId);
      secureStorage.storeJWT(jwt);
    });

    test('should clear all stored data', () => {
      secureStorage.clearAll();
      
      expect(secureStorage.getDeviceId()).toBeNull();
      expect(secureStorage.getJWT()).toBeNull();
      
      expect(mockLocalStorage.removeItem).toHaveBeenCalledWith('jwt_auth_secure_device_id');
      expect(mockLocalStorage.removeItem).toHaveBeenCalledWith('jwt_auth_secure_jwt_token');
      expect(mockLocalStorage.removeItem).toHaveBeenCalledWith('jwt_auth_device_id_timestamp');
      expect(mockLocalStorage.removeItem).toHaveBeenCalledWith('jwt_auth_jwt_timestamp');
    });

    test('should clear only session data, preserving device ID', () => {
      secureStorage.clearSession();
      
      expect(secureStorage.getDeviceId()).toBe(deviceId); // Should still be there
      expect(secureStorage.getJWT()).toBeNull(); // Should be cleared
      
      expect(mockLocalStorage.removeItem).toHaveBeenCalledWith('jwt_auth_secure_jwt_token');
      expect(mockLocalStorage.removeItem).toHaveBeenCalledWith('jwt_auth_jwt_timestamp');
      expect(mockLocalStorage.removeItem).not.toHaveBeenCalledWith('jwt_auth_secure_device_id');
      expect(mockLocalStorage.removeItem).not.toHaveBeenCalledWith('jwt_auth_device_id_timestamp');
    });

    test('should handle cleanup errors gracefully', () => {
      // Mock localStorage to throw an error
      (mockLocalStorage.removeItem as jest.Mock).mockImplementation(() => {
        throw new Error('Storage access denied');
      });

      // Should not throw
      expect(() => {
        secureStorage.clearAll();
      }).not.toThrow();

      expect(() => {
        secureStorage.clearSession();
      }).not.toThrow();
    });
  });

  describe('Storage Information', () => {
    test('should return correct storage info when empty', () => {
      const info = secureStorage.getStorageInfo();
      
      expect(info).toEqual({
        hasDeviceId: false,
        hasJWT: false,
        deviceIdTimestamp: undefined,
        jwtTimestamp: undefined,
        storageType: 'localStorage',
      });
    });

    test('should return correct storage info with data', () => {
      const deviceId = '12345678-1234-1234-1234-123456789abc';
      const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      
      secureStorage.storeDeviceId(deviceId);
      secureStorage.storeJWT(jwt);
      
      const info = secureStorage.getStorageInfo();
      
      expect(info.hasDeviceId).toBe(true);
      expect(info.hasJWT).toBe(true);
      expect(info.deviceIdTimestamp).toBeInstanceOf(Date);
      expect(info.jwtTimestamp).toBeInstanceOf(Date);
      expect(info.storageType).toBe('localStorage');
    });

    test('should report storage availability correctly', () => {
      expect(secureStorage.isStorageAvailable()).toBe(true);
    });
  });

  describe('Storage Fallback Mechanisms', () => {
    test('should fallback to sessionStorage when localStorage fails', () => {
      // Mock localStorage to be unavailable
      Object.defineProperty(window, 'localStorage', {
        value: {
          setItem: () => { throw new Error('localStorage unavailable'); },
          getItem: () => { throw new Error('localStorage unavailable'); },
          removeItem: () => { throw new Error('localStorage unavailable'); },
        },
        writable: true,
      });

      // Create new instance to trigger storage initialization
      const fallbackStorage = new BrowserSecureStorage();
      const info = fallbackStorage.getStorageInfo();
      
      expect(info.storageType).toBe('sessionStorage');
    });

    test('should fallback to memory storage when both localStorage and sessionStorage fail', () => {
      // Mock both storage types to be unavailable
      Object.defineProperty(window, 'localStorage', {
        value: {
          setItem: () => { throw new Error('localStorage unavailable'); },
          getItem: () => { throw new Error('localStorage unavailable'); },
          removeItem: () => { throw new Error('localStorage unavailable'); },
        },
        writable: true,
      });
      Object.defineProperty(window, 'sessionStorage', {
        value: {
          setItem: () => { throw new Error('sessionStorage unavailable'); },
          getItem: () => { throw new Error('sessionStorage unavailable'); },
          removeItem: () => { throw new Error('sessionStorage unavailable'); },
        },
        writable: true,
      });

      // Create new instance to trigger storage initialization
      const memoryStorage = new BrowserSecureStorage();
      const info = memoryStorage.getStorageInfo();
      
      expect(info.storageType).toBe('memory');
      expect(memoryStorage.isStorageAvailable()).toBe(false);
    });

    test('should work correctly with memory storage fallback', () => {
      // Force memory storage
      Object.defineProperty(window, 'localStorage', {
        value: {
          setItem: () => { throw new Error('localStorage unavailable'); },
          getItem: () => { throw new Error('localStorage unavailable'); },
          removeItem: () => { throw new Error('localStorage unavailable'); },
        },
        writable: true,
      });
      Object.defineProperty(window, 'sessionStorage', {
        value: {
          setItem: () => { throw new Error('sessionStorage unavailable'); },
          getItem: () => { throw new Error('sessionStorage unavailable'); },
          removeItem: () => { throw new Error('sessionStorage unavailable'); },
        },
        writable: true,
      });

      const memoryStorage = new BrowserSecureStorage();
      const deviceId = '12345678-1234-1234-1234-123456789abc';
      const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

      // Should work with memory storage
      memoryStorage.storeDeviceId(deviceId);
      memoryStorage.storeJWT(jwt);

      expect(memoryStorage.getDeviceId()).toBe(deviceId);
      expect(memoryStorage.getJWT()).toBe(jwt);

      // Clear should work
      memoryStorage.clearAll();
      expect(memoryStorage.getDeviceId()).toBeNull();
      expect(memoryStorage.getJWT()).toBeNull();
    });
  });

  describe('Factory Function', () => {
    test('should create SecureStorage instance', () => {
      const storage = createSecureStorage();
      expect(storage).toBeInstanceOf(BrowserSecureStorage);
    });
  });

  describe('Utility Functions', () => {
    const deviceId = '12345678-1234-1234-1234-123456789abc';
    const validJWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZGV2aWNlSWQiOiIxMjM0NTY3OC0xMjM0LTEyMzQtMTIzNC0xMjM0NTY3ODlhYmMiLCJleHAiOjk5OTk5OTk5OTksImlhdCI6MTUxNjIzOTAyMn0.invalid_signature_for_testing';
    const expiredJWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZGV2aWNlSWQiOiIxMjM0NTY3OC0xMjM0LTEyMzQtMTIzNC0xMjM0NTY3ODlhYmMiLCJleHAiOjE1MTYyMzkwMjIsImlhdCI6MTUxNjIzOTAyMn0.invalid_signature_for_testing';

    beforeEach(() => {
      secureStorage.storeDeviceId(deviceId);
      secureStorage.storeJWT(validJWT);
    });

    test('should check if storage has required auth data', () => {
      expect(SecureStorageUtils.hasRequiredAuthData(secureStorage)).toBe(true);
      
      secureStorage.clearAll();
      expect(SecureStorageUtils.hasRequiredAuthData(secureStorage)).toBe(false);
    });

    test('should detect expired JWT tokens', () => {
      expect(SecureStorageUtils.isJWTExpired(validJWT)).toBe(false);
      expect(SecureStorageUtils.isJWTExpired(expiredJWT)).toBe(true);
      expect(SecureStorageUtils.isJWTExpired('invalid.jwt')).toBe(true);
    });

    test('should extract device ID from JWT', () => {
      const extractedDeviceId = SecureStorageUtils.extractDeviceIdFromJWT(validJWT);
      expect(extractedDeviceId).toBe(deviceId);
      
      const invalidExtraction = SecureStorageUtils.extractDeviceIdFromJWT('invalid.jwt');
      expect(invalidExtraction).toBeNull();
    });

    test('should create namespaced keys', () => {
      const key = SecureStorageUtils.createNamespacedKey('test_key');
      expect(key).toBe('jwt_auth_test_key');
      
      const customNamespace = SecureStorageUtils.createNamespacedKey('test_key', 'custom');
      expect(customNamespace).toBe('custom_test_key');
    });

    test('should handle secure string clearing', () => {
      // This is more of a symbolic test since JavaScript can't truly clear memory
      expect(() => {
        SecureStorageUtils.secureClearString('sensitive_data');
      }).not.toThrow();
    });
  });

  describe('Edge Cases and Error Handling', () => {
    test('should handle malformed UUID validation', () => {
      const malformedUUIDs = [
        '',
        '12345678-1234-1234-1234', // Too short
        '12345678-1234-1234-1234-123456789abcd', // Too long
        '12345678-1234-1234-1234-123456789abg', // Invalid character
        '12345678_1234_1234_1234_123456789abc', // Wrong separator
      ];

      malformedUUIDs.forEach(uuid => {
        expect(() => {
          secureStorage.storeDeviceId(uuid);
        }).toThrow('Invalid device ID format');
      });
    });

    test('should handle malformed JWT validation', () => {
      const malformedJWTs = [
        '',
        'single_part',
        'two.parts',
        'three.parts.but.four', // Too many parts
        'invalid..signature', // Empty part
        'header.payload.signature with spaces', // Invalid characters
      ];

      malformedJWTs.forEach(jwt => {
        expect(() => {
          secureStorage.storeJWT(jwt);
        }).toThrow('Invalid JWT token format');
      });
    });

    test('should handle storage retrieval errors gracefully', () => {
      // Mock getItem to throw an error
      (mockLocalStorage.getItem as jest.Mock).mockImplementation(() => {
        throw new Error('Storage access denied');
      });

      expect(secureStorage.getDeviceId()).toBeNull();
      expect(secureStorage.getJWT()).toBeNull();
    });

    test('should handle timestamp parsing errors gracefully', () => {
      // Store valid data first
      const deviceId = '12345678-1234-1234-1234-123456789abc';
      secureStorage.storeDeviceId(deviceId);

      // Mock timestamp retrieval to return invalid data
      (mockLocalStorage.getItem as jest.Mock).mockImplementation((key: string) => {
        if (key === 'jwt_auth_secure_device_id') return deviceId;
        if (key === 'jwt_auth_device_id_timestamp') return 'invalid_timestamp';
        return null;
      });

      const info = secureStorage.getStorageInfo();
      expect(info.hasDeviceId).toBe(true);
      expect(info.deviceIdTimestamp).toBeUndefined(); // Should handle parsing error gracefully
    });
  });
});