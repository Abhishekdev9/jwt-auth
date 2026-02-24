/**
 * Unit tests for AuthenticationService
 * 
 * Tests the comprehensive authentication service integration including:
 * - Service initialization and configuration
 * - Device registration and key rotation
 * - Authentication flow and token management
 * - Authenticated request handling
 * - Error handling and state management
 * - Automatic refresh and rotation features
 */

import { 
  ComprehensiveAuthenticationService,
  AuthenticationService,
  AuthenticationConfig,
  AuthenticationState,
  createAuthenticationService,
  AuthenticationServiceUtils
} from '../AuthenticationService';
import { DeviceKeypairManager } from '../DeviceKeypairManager';
import { SecureStorage } from '../SecureStorage';
import { RequestSigner } from '../RequestSigner';
import { ChallengeRequester } from '../ChallengeRequester';

// Mock the component modules
jest.mock('../DeviceKeypairManager');
jest.mock('../SecureStorage');
jest.mock('../RequestSigner');
jest.mock('../ChallengeRequester');

// Mock fetch globally
global.fetch = jest.fn();

// Mock timers
jest.useFakeTimers();

describe('AuthenticationService', () => {
  let service: AuthenticationService;
  let mockKeypairManager: jest.Mocked<DeviceKeypairManager>;
  let mockSecureStorage: jest.Mocked<SecureStorage>;
  let mockRequestSigner: jest.Mocked<RequestSigner>;
  let mockChallengeRequester: jest.Mocked<ChallengeRequester>;
  let mockFetch: jest.MockedFunction<typeof fetch>;

  beforeEach(() => {
    // Reset all mocks
    jest.clearAllMocks();
    mockFetch = global.fetch as jest.MockedFunction<typeof fetch>;

    // Create mock implementations
    mockKeypairManager = {
      generateKeypair: jest.fn(),
      rotateKeypair: jest.fn(),
      getPublicKey: jest.fn(),
      getDeviceId: jest.fn(),
      signData: jest.fn(),
      clearKeypair: jest.fn(),
      isKeypairValid: jest.fn(),
      getKeyRotationHistory: jest.fn()
    };

    mockSecureStorage = {
      storeDeviceId: jest.fn(),
      getDeviceId: jest.fn(),
      storeJWT: jest.fn(),
      getJWT: jest.fn(),
      clearAll: jest.fn(),
      clearSession: jest.fn(),
      isStorageAvailable: jest.fn(),
      getStorageInfo: jest.fn()
    };

    mockRequestSigner = {
      signChallenge: jest.fn(),
      signPayload: jest.fn(),
      createAuthHeaders: jest.fn(),
      signRequest: jest.fn(),
      validateChallengeData: jest.fn(),
      getDeviceId: jest.fn(),
      isReady: jest.fn()
    };

    mockChallengeRequester = {
      requestChallenge: jest.fn(),
      validateChallengeFormat: jest.fn(),
      validateNonceFormat: jest.fn(),
      validateChallengeResponse: jest.fn(),
      isReady: jest.fn()
    };

    // Mock the factory functions
    const mockCreateDeviceKeypairManager = jest.requireMock('../DeviceKeypairManager').createDeviceKeypairManager;
    const mockCreateSecureStorage = jest.requireMock('../SecureStorage').createSecureStorage;
    const mockCreateRequestSigner = jest.requireMock('../RequestSigner').createRequestSigner;
    const mockCreateChallengeRequester = jest.requireMock('../ChallengeRequester').createChallengeRequester;

    mockCreateDeviceKeypairManager.mockReturnValue(mockKeypairManager);
    mockCreateSecureStorage.mockReturnValue(mockSecureStorage);
    mockCreateRequestSigner.mockReturnValue(mockRequestSigner);
    mockCreateChallengeRequester.mockReturnValue(mockChallengeRequester);

    // Create service instance
    service = createAuthenticationService();
  });

  afterEach(async () => {
    // Clear all timers and shutdown service
    jest.clearAllTimers();
    try {
      await service.shutdown();
    } catch (error) {
      // Ignore shutdown errors in tests
    }
  });

  describe('Initialization', () => {
    it('should initialize with default configuration', async () => {
      // Setup mocks
      mockSecureStorage.getDeviceId.mockReturnValue(null);
      mockSecureStorage.getJWT.mockReturnValue(null);

      await service.initialize();

      const state = service.getState();
      expect(state.isInitialized).toBe(true);
      expect(state.lastError).toBeNull();
    });

    it('should initialize with custom configuration', async () => {
      const config: AuthenticationConfig = {
        baseUrl: 'https://api.example.com',
        autoRefreshToken: false,
        autoRotateKeys: false,
        enableLogging: false
      };

      mockSecureStorage.getDeviceId.mockReturnValue(null);
      mockSecureStorage.getJWT.mockReturnValue(null);

      await service.initialize(config);

      const state = service.getState();
      expect(state.isInitialized).toBe(true);
    });

    it('should load existing state during initialization', async () => {
      const deviceId = 'test-device-id';
      const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZGV2aWNlSWQiOiJ0ZXN0LWRldmljZS1pZCIsImV4cCI6OTk5OTk5OTk5OX0.test';

      mockSecureStorage.getDeviceId.mockReturnValue(deviceId);
      mockSecureStorage.getJWT.mockReturnValue(token);

      await service.initialize();

      const state = service.getState();
      expect(state.deviceId).toBe(deviceId);
      expect(state.hasValidToken).toBe(true);
    });

    it('should handle initialization errors gracefully', async () => {
      mockSecureStorage.getDeviceId.mockImplementation(() => {
        throw new Error('Storage error');
      });

      await expect(service.initialize()).rejects.toThrow();
    });
  });

  describe('Device Registration', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue(null);
      mockSecureStorage.getJWT.mockReturnValue(null);
      await service.initialize();
    });

    it('should register a new device successfully', async () => {
      const mockKeypair = {
        publicKey: {} as CryptoKey,
        privateKey: {} as CryptoKey,
        deviceId: 'test-device-id',
        createdAt: new Date()
      };

      const mockPublicKeyData = new ArrayBuffer(64);
      const mockResponse = {
        token: 'mock-jwt-token',
        deviceId: 'test-device-id'
      };

      // Setup mocks
      mockKeypairManager.generateKeypair.mockResolvedValue(mockKeypair);
      
      // Mock crypto.subtle.exportKey
      Object.defineProperty(global, 'crypto', {
        value: {
          subtle: {
            exportKey: jest.fn().mockResolvedValue(mockPublicKeyData)
          }
        },
        writable: true
      });

      mockFetch.mockResolvedValue({
        ok: true,
        json: jest.fn().mockResolvedValue(mockResponse)
      } as any);

      const result = await service.registerDevice();

      expect(result.deviceId).toBe('test-device-id');
      expect(result.jwtToken).toBe('mock-jwt-token');
      expect(mockSecureStorage.storeJWT).toHaveBeenCalledWith('mock-jwt-token');
      expect(mockSecureStorage.storeDeviceId).toHaveBeenCalledWith('test-device-id');

      const state = service.getState();
      expect(state.isAuthenticated).toBe(true);
      expect(state.deviceId).toBe('test-device-id');
    });

    it('should handle device registration failure', async () => {
      const mockKeypair = {
        publicKey: {} as CryptoKey,
        privateKey: {} as CryptoKey,
        deviceId: 'test-device-id',
        createdAt: new Date()
      };

      mockKeypairManager.generateKeypair.mockResolvedValue(mockKeypair);
      
      Object.defineProperty(global, 'crypto', {
        value: {
          subtle: {
            exportKey: jest.fn().mockResolvedValue(new ArrayBuffer(64))
          }
        },
        writable: true
      });

      mockFetch.mockResolvedValue({
        ok: false,
        status: 400,
        text: jest.fn().mockResolvedValue('Bad Request')
      } as any);

      await expect(service.registerDevice()).rejects.toThrow('Device registration failed');
    });
  });

  describe('Key Rotation', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');
      await service.initialize();
    });

    it('should rotate device keys successfully', async () => {
      const mockNewKeypair = {
        publicKey: {} as CryptoKey,
        privateKey: {} as CryptoKey,
        deviceId: 'new-device-id',
        createdAt: new Date()
      };

      mockKeypairManager.rotateKeypair.mockResolvedValue(mockNewKeypair);
      
      Object.defineProperty(global, 'crypto', {
        value: {
          subtle: {
            exportKey: jest.fn().mockResolvedValue(new ArrayBuffer(64))
          }
        },
        writable: true
      });

      mockFetch.mockResolvedValue({
        ok: true,
        json: jest.fn().mockResolvedValue({ success: true })
      } as any);

      await service.rotateDeviceKeys('Test rotation');

      expect(mockKeypairManager.rotateKeypair).toHaveBeenCalledWith('Test rotation');
      expect(mockSecureStorage.storeDeviceId).toHaveBeenCalledWith('new-device-id');

      const state = service.getState();
      expect(state.deviceId).toBe('new-device-id');
      expect(state.keyRotationHistory).toHaveLength(1);
      expect(state.keyRotationHistory[0].reason).toBe('Test rotation');
    });

    it('should handle key rotation failure', async () => {
      mockKeypairManager.rotateKeypair.mockRejectedValue(new Error('Rotation failed'));

      await expect(service.rotateDeviceKeys()).rejects.toThrow('Rotation failed');
    });
  });

  describe('Authentication', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');
      await service.initialize();
    });

    it('should authenticate successfully with valid token', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockSecureStorage.getJWT.mockReturnValue('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjo5OTk5OTk5OTk5fQ.test');

      // Mock successful validation request
      mockChallengeRequester.requestChallenge.mockResolvedValue({
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      });

      mockRequestSigner.signRequest.mockResolvedValue({
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      });

      mockFetch.mockResolvedValue({
        ok: true,
        json: jest.fn().mockResolvedValue({ valid: true })
      } as any);

      const result = await service.authenticate();

      expect(result).toBe(true);
      const state = service.getState();
      expect(state.isAuthenticated).toBe(true);
    }, 15000);

    it('should fail authentication with invalid keypair', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(false);

      const result = await service.authenticate();

      expect(result).toBe(false);
      const state = service.getState();
      expect(state.isAuthenticated).toBe(false);
    });

    it('should fail authentication without JWT token', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockSecureStorage.getJWT.mockReturnValue(null);

      const result = await service.authenticate();

      expect(result).toBe(false);
    });
  });

  describe('Token Refresh', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');
      await service.initialize();
    });

    it('should refresh token successfully', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockKeypairManager.getDeviceId.mockReturnValue('test-device-id');

      mockChallengeRequester.requestChallenge.mockResolvedValue({
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      });

      mockRequestSigner.signRequest.mockResolvedValue({
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      });

      mockFetch.mockResolvedValue({
        ok: true,
        json: jest.fn().mockResolvedValue({ token: 'new-jwt-token' })
      } as any);

      const result = await service.refreshToken();

      expect(result).toBe(true);
      expect(mockSecureStorage.storeJWT).toHaveBeenCalledWith('new-jwt-token');

      const state = service.getState();
      expect(state.isAuthenticated).toBe(true);
      expect(state.hasValidToken).toBe(true);
    });

    it('should handle token refresh failure', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockKeypairManager.getDeviceId.mockReturnValue('test-device-id');

      mockChallengeRequester.requestChallenge.mockRejectedValue(new Error('Challenge failed'));

      const result = await service.refreshToken();

      expect(result).toBe(false);
      const state = service.getState();
      expect(state.isAuthenticated).toBe(false);
    });
  });

  describe('Authenticated Requests', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjo5OTk5OTk5OTk5fQ.test');
      await service.initialize();
      
      // Set authenticated state
      const serviceImpl = service as any;
      serviceImpl.updateState({
        isAuthenticated: true,
        hasValidKeypair: true,
        hasValidToken: true
      });
    });

    it('should make authenticated request successfully', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockKeypairManager.getDeviceId.mockReturnValue('test-device-id');

      mockChallengeRequester.requestChallenge.mockResolvedValue({
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      });

      mockRequestSigner.signRequest.mockResolvedValue({
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      });

      const mockResponse = {
        ok: true,
        json: jest.fn().mockResolvedValue({ data: 'test' })
      };
      mockFetch.mockResolvedValue(mockResponse as any);

      const response = await service.makeAuthenticatedRequest('/api/test');

      expect(response).toBe(mockResponse);
      expect(mockFetch).toHaveBeenCalledWith(
        '/api/test',
        expect.objectContaining({
          method: 'GET',
          headers: expect.objectContaining({
            'X-Device-Signature': 'device-sig',
            'X-Payload-Signature': 'payload-sig'
          })
        })
      );
    });

    it('should handle authenticated request failure', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(false);

      await expect(service.makeAuthenticatedRequest('/api/test'))
        .rejects.toThrow('Not authenticated or no valid keypair available');
    }, 15000);

    it('should retry failed requests', async () => {
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockKeypairManager.getDeviceId.mockReturnValue('test-device-id');

      mockChallengeRequester.requestChallenge.mockResolvedValue({
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      });

      mockRequestSigner.signRequest.mockResolvedValue({
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      });

      // First call fails, second succeeds
      mockFetch
        .mockRejectedValueOnce(new Error('Network error'))
        .mockResolvedValueOnce({
          ok: true,
          json: jest.fn().mockResolvedValue({ data: 'test' })
        } as any);

      const response = await service.makeAuthenticatedRequest('/api/test', { retryAttempts: 1 });

      expect(mockFetch).toHaveBeenCalledTimes(2);
      expect(response.ok).toBe(true);
    }, 15000);
  });

  describe('Logout', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');
      await service.initialize();
    });

    it('should logout successfully', async () => {
      // Set authenticated state
      const serviceImpl = service as any;
      serviceImpl.updateState({ isAuthenticated: true });

      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockKeypairManager.getDeviceId.mockReturnValue('test-device-id');

      mockChallengeRequester.requestChallenge.mockResolvedValue({
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000),
        serverTimestamp: new Date()
      });

      mockRequestSigner.signRequest.mockResolvedValue({
        'X-Device-Signature': 'device-sig',
        'X-Payload-Signature': 'payload-sig',
        'X-Timestamp': '1234567890',
        'X-Nonce': 'nonce',
        'X-Challenge': 'challenge',
        'Authorization': 'Bearer token'
      });

      mockFetch.mockResolvedValue({
        ok: true,
        json: jest.fn().mockResolvedValue({ success: true })
      } as any);

      await service.logout();

      expect(mockKeypairManager.clearKeypair).toHaveBeenCalled();
      expect(mockSecureStorage.clearAll).toHaveBeenCalled();

      const state = service.getState();
      expect(state.isAuthenticated).toBe(false);
      expect(state.deviceId).toBeNull();
    });

    it('should handle logout notification failure gracefully', async () => {
      const serviceImpl = service as any;
      serviceImpl.updateState({ isAuthenticated: true });

      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockChallengeRequester.requestChallenge.mockRejectedValue(new Error('Network error'));

      await service.logout();

      // Should still clear local data even if notification fails
      expect(mockKeypairManager.clearKeypair).toHaveBeenCalled();
      expect(mockSecureStorage.clearAll).toHaveBeenCalled();

      const state = service.getState();
      expect(state.isAuthenticated).toBe(false);
    });
  });

  describe('State Management', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue(null);
      mockSecureStorage.getJWT.mockReturnValue(null);
      await service.initialize();
    });

    it('should notify state change callbacks', async () => {
      const callback = jest.fn();
      const unsubscribe = service.onStateChange(callback);

      // Trigger a state change
      await service.initialize();

      expect(callback).toHaveBeenCalled();
      
      unsubscribe();
    });

    it('should notify error callbacks', async () => {
      const errorCallback = jest.fn();
      const unsubscribe = service.onError(errorCallback);

      mockKeypairManager.generateKeypair.mockRejectedValue(new Error('Test error'));

      try {
        await service.registerDevice();
      } catch (error) {
        // Expected to throw
      }

      expect(errorCallback).toHaveBeenCalledWith(expect.any(Error));
      
      unsubscribe();
    });

    it('should return current state', () => {
      const state = service.getState();

      expect(state).toHaveProperty('isAuthenticated');
      expect(state).toHaveProperty('isInitialized');
      expect(state).toHaveProperty('deviceId');
      expect(state).toHaveProperty('hasValidKeypair');
      expect(state).toHaveProperty('hasValidToken');
    });
  });

  describe('Utility Methods', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');
      await service.initialize();
    });

    it('should check if service is ready', () => {
      const serviceImpl = service as any;
      serviceImpl.updateState({
        isInitialized: true,
        isAuthenticated: true
      });
      
      mockKeypairManager.isKeypairValid.mockReturnValue(true);
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');

      expect(service.isReady()).toBe(true);
    });

    it('should return device ID', () => {
      const serviceImpl = service as any;
      serviceImpl.updateState({ deviceId: 'test-device-id' });

      expect(service.getDeviceId()).toBe('test-device-id');
    });

    it('should return JWT token', () => {
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');

      expect(service.getJWTToken()).toBe('mock-jwt-token');
    });
  });

  describe('Shutdown', () => {
    beforeEach(async () => {
      mockSecureStorage.getDeviceId.mockReturnValue('test-device-id');
      mockSecureStorage.getJWT.mockReturnValue('mock-jwt-token');
      await service.initialize();
    });

    it('should shutdown cleanly', async () => {
      await service.shutdown();

      expect(mockKeypairManager.clearKeypair).toHaveBeenCalled();
      expect(mockSecureStorage.clearSession).toHaveBeenCalled();

      const state = service.getState();
      expect(state.isInitialized).toBe(false);
      expect(state.isAuthenticated).toBe(false);
    });
  });

  describe('AuthenticationServiceUtils', () => {
    it('should create default configuration', () => {
      const config = AuthenticationServiceUtils.createDefaultConfig();

      expect(config).toHaveProperty('baseUrl', '');
      expect(config).toHaveProperty('autoRefreshToken', true);
      expect(config).toHaveProperty('autoRotateKeys', true);
      expect(config).toHaveProperty('keyRotationIntervalHours', 24);
    });

    it('should validate configuration', () => {
      const validConfig: AuthenticationConfig = {
        keyRotationIntervalHours: 24,
        tokenRefreshThresholdMinutes: 5,
        maxRetryAttempts: 3,
        requestTimeoutMs: 10000
      };

      const errors = AuthenticationServiceUtils.validateConfig(validConfig);
      expect(errors).toHaveLength(0);
    });

    it('should detect invalid configuration', () => {
      const invalidConfig: AuthenticationConfig = {
        keyRotationIntervalHours: 0,
        tokenRefreshThresholdMinutes: 0,
        maxRetryAttempts: -1,
        requestTimeoutMs: 500
      };

      const errors = AuthenticationServiceUtils.validateConfig(invalidConfig);
      expect(errors.length).toBeGreaterThan(0);
    });

    it('should create mock state', () => {
      const mockState = AuthenticationServiceUtils.createMockState({
        isAuthenticated: true,
        deviceId: 'test-device'
      });

      expect(mockState.isAuthenticated).toBe(true);
      expect(mockState.deviceId).toBe('test-device');
      expect(mockState.isInitialized).toBe(false); // default value
    });
  });
});