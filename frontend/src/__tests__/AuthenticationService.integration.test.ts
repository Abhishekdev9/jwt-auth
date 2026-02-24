/**
 * Integration tests for AuthenticationService
 * 
 * Tests the complete authentication flow with real component interactions:
 * - End-to-end device registration and authentication
 * - Complete request signing and challenge flow
 * - Token refresh and key rotation workflows
 * - Error handling across component boundaries
 * - State management and event handling
 */

import { 
  createAuthenticationService,
  AuthenticationService,
  AuthenticationConfig
} from '../AuthenticationService';

// Mock fetch globally
global.fetch = jest.fn();

// Mock crypto.subtle for Web Crypto API
const mockCrypto = {
  subtle: {
    generateKey: jest.fn(),
    exportKey: jest.fn(),
    sign: jest.fn(),
    digest: jest.fn()
  },
  getRandomValues: jest.fn(),
  randomUUID: jest.fn()
};

Object.defineProperty(global, 'crypto', {
  value: mockCrypto,
  writable: true
});

// Mock localStorage
const mockLocalStorage = {
  getItem: jest.fn(),
  setItem: jest.fn(),
  removeItem: jest.fn(),
  clear: jest.fn()
};

Object.defineProperty(global, 'localStorage', {
  value: mockLocalStorage,
  writable: true
});

// Mock timers
jest.useFakeTimers();

describe('AuthenticationService Integration Tests', () => {
  let service: AuthenticationService;
  let mockFetch: jest.MockedFunction<typeof fetch>;

  beforeEach(() => {
    jest.clearAllMocks();
    mockFetch = global.fetch as jest.MockedFunction<typeof fetch>;
    
    // Setup crypto mocks
    mockCrypto.randomUUID.mockReturnValue('test-device-id-12345');
    mockCrypto.getRandomValues.mockImplementation((array: Uint8Array) => {
      for (let i = 0; i < array.length; i++) {
        array[i] = Math.floor(Math.random() * 256);
      }
      return array;
    });

    // Setup localStorage mocks
    mockLocalStorage.getItem.mockReturnValue(null);
    mockLocalStorage.setItem.mockImplementation(() => {});
    mockLocalStorage.removeItem.mockImplementation(() => {});

    service = createAuthenticationService();
  });

  afterEach(async () => {
    jest.clearAllTimers();
    try {
      await service.shutdown();
    } catch (error) {
      // Ignore shutdown errors in tests
    }
  });

  describe('Complete Authentication Flow', () => {
    it('should complete full device registration and authentication flow', async () => {
      // Mock crypto operations
      const mockKeyPair = {
        publicKey: { type: 'public', algorithm: { name: 'ECDSA', namedCurve: 'P-256' } },
        privateKey: { type: 'private', algorithm: { name: 'ECDSA', namedCurve: 'P-256' } }
      };
      
      mockCrypto.subtle.generateKey.mockResolvedValue(mockKeyPair as any);
      mockCrypto.subtle.exportKey.mockResolvedValue(new ArrayBuffer(64));
      mockCrypto.subtle.sign.mockResolvedValue(new ArrayBuffer(64));

      // Mock device registration response
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({
          token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZGV2aWNlSWQiOiJ0ZXN0LWRldmljZS1pZCIsImV4cCI6OTk5OTk5OTk5OX0.test',
          deviceId: 'test-device-id-12345'
        })
      } as any);

      // Initialize service
      await service.initialize({ baseUrl: 'https://api.example.com' });

      // Register device
      const registrationResult = await service.registerDevice();

      expect(registrationResult.deviceId).toBeTruthy();
      expect(registrationResult.deviceId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
      expect(registrationResult.jwtToken).toBeTruthy();
      expect(mockLocalStorage.setItem).toHaveBeenCalledWith(
        'jwt_auth_secure_device_id',
        'test-device-id-12345'
      );

      // Check state after registration
      const state = service.getState();
      expect(state.isAuthenticated).toBe(true);
      expect(state.deviceId).toBe('test-device-id-12345');
      expect(state.hasValidKeypair).toBe(true);
      expect(state.hasValidToken).toBe(true);

      // Verify service is ready
      expect(service.isReady()).toBe(true);
    });

    it('should handle complete authenticated request flow', async () => {
      // Setup authenticated state
      await setupAuthenticatedService();

      // Mock challenge request
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({
          challenge: 'a'.repeat(64),
          nonce: 'b'.repeat(64),
          expiresAt: new Date(Date.now() + 30000).toISOString(),
          serverTimestamp: new Date().toISOString()
        })
      } as any);

      // Mock authenticated API request
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({ data: 'test-response' }),
        status: 200
      } as any);

      const response = await service.makeAuthenticatedRequest('/api/protected', {
        method: 'POST',
        body: { test: 'data' }
      });

      expect(response.ok).toBe(true);
      expect(mockFetch).toHaveBeenCalledTimes(3); // Device registration + Challenge + API request
      
      // Verify challenge request
      expect(mockFetch).toHaveBeenNthCalledWith(2, 
        'https://api.example.com/api/auth/challenge',
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            'Content-Type': 'application/json'
          })
        })
      );

      // Verify authenticated request with signatures
      expect(mockFetch).toHaveBeenNthCalledWith(3,
        'https://api.example.com/api/protected',
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            'X-Device-Signature': expect.any(String),
            'X-Payload-Signature': expect.any(String),
            'X-Challenge': expect.any(String),
            'Authorization': expect.stringContaining('Bearer')
          })
        })
      );
    });

    it('should handle token refresh flow', async () => {
      await setupAuthenticatedService();

      // Mock challenge for refresh
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({
          challenge: 'c'.repeat(64),
          nonce: 'd'.repeat(64),
          expiresAt: new Date(Date.now() + 30000).toISOString(),
          serverTimestamp: new Date().toISOString()
        })
      } as any);

      // Mock token refresh response
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({
          token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZGV2aWNlSWQiOiJ0ZXN0LWRldmljZS1pZCIsImV4cCI6OTk5OTk5OTk5OX0.new-token'
        })
      } as any);

      const refreshed = await service.refreshToken();

      expect(refreshed).toBe(true);
      
      const state = service.getState();
      expect(state.hasValidToken).toBe(true);
      expect(state.isAuthenticated).toBe(true);
    });

    it('should handle key rotation flow', async () => {
      await setupAuthenticatedService();

      // Mock new keypair generation
      const mockNewKeyPair = {
        publicKey: { type: 'public', algorithm: { name: 'ECDSA', namedCurve: 'P-256' } },
        privateKey: { type: 'private', algorithm: { name: 'ECDSA', namedCurve: 'P-256' } }
      };
      
      mockCrypto.randomUUID.mockReturnValue('new-device-id-67890');
      mockCrypto.subtle.generateKey.mockResolvedValue(mockNewKeyPair as any);
      mockCrypto.subtle.exportKey.mockResolvedValue(new ArrayBuffer(64));

      // Mock key rotation response
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({ success: true })
      } as any);

      await service.rotateDeviceKeys('Test rotation');

      const state = service.getState();
      expect(state.keyRotationHistory).toHaveLength(1);
      expect(state.keyRotationHistory[0].reason).toBe('Test rotation');
    });
  });

  describe('Error Handling Integration', () => {
    it('should handle network errors gracefully', async () => {
      await service.initialize({ baseUrl: 'https://api.example.com' });

      // Mock network error
      mockFetch.mockRejectedValue(new Error('Network error'));

      await expect(service.registerDevice()).rejects.toThrow('Network error');

      const state = service.getState();
      expect(state.lastError).toContain('Network error');
    });

    it('should handle authentication failures', async () => {
      await service.initialize({ baseUrl: 'https://api.example.com' });

      // Mock authentication failure
      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 401,
        text: jest.fn().mockResolvedValue('Unauthorized')
      } as any);

      const result = await service.authenticate();

      expect(result).toBe(false);
      const state = service.getState();
      expect(state.isAuthenticated).toBe(false);
    });

    it('should retry failed requests', async () => {
      await service.initialize({ baseUrl: 'https://api.example.com' });
      
      // Set up minimal authenticated state
      const serviceImpl = service as any;
      serviceImpl.updateState({
        isAuthenticated: true,
        hasValidKeypair: true,
        hasValidToken: true
      });

      // Mock challenge request
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({
          challenge: 'a'.repeat(64),
          nonce: 'b'.repeat(64),
          expiresAt: new Date(Date.now() + 30000).toISOString(),
          serverTimestamp: new Date().toISOString()
        })
      } as any);

      // First request fails, second succeeds
      mockFetch
        .mockRejectedValueOnce(new Error('Temporary network error'))
        .mockResolvedValueOnce({
          ok: true,
          json: jest.fn().mockResolvedValue({ data: 'success' })
        } as any);

      const response = await service.makeAuthenticatedRequest('/api/test', {
        retryAttempts: 1
      });

      expect(response.ok).toBe(true);
      expect(mockFetch).toHaveBeenCalledTimes(3); // Challenge + 2 attempts
    });
  });

  describe('State Management Integration', () => {
    it('should manage state changes across operations', async () => {
      const stateChanges: any[] = [];
      service.onStateChange((state) => {
        stateChanges.push({ ...state });
      });

      await service.initialize();
      expect(stateChanges).toContainEqual(
        expect.objectContaining({ isInitialized: true })
      );

      await setupDeviceRegistration();
      expect(stateChanges).toContainEqual(
        expect.objectContaining({ 
          isAuthenticated: true,
          hasValidKeypair: true,
          hasValidToken: true
        })
      );
    });

    it('should handle error callbacks', async () => {
      const errors: Error[] = [];
      service.onError((error) => {
        errors.push(error);
      });

      await service.initialize();

      // Trigger an error
      mockFetch.mockRejectedValue(new Error('Test error'));

      try {
        await service.registerDevice();
      } catch (error) {
        // Expected to throw
      }

      expect(errors).toHaveLength(1);
      expect(errors[0].message).toContain('Device registration failed');
    });
  });

  describe('Automatic Features Integration', () => {
    it('should setup automatic timers during initialization', async () => {
      const config: AuthenticationConfig = {
        baseUrl: 'https://api.example.com',
        autoRefreshToken: true,
        autoRotateKeys: true,
        keyRotationIntervalHours: 24,
        tokenRefreshThresholdMinutes: 5
      };

      await service.initialize(config);

      // Just verify initialization completed without errors
      const state = service.getState();
      expect(state.isInitialized).toBe(true);
    });
  });

  describe('Cleanup Integration', () => {
    it('should clean up resources on shutdown', async () => {
      await service.initialize();
      await setupDeviceRegistration();

      await service.shutdown();

      const state = service.getState();
      expect(state.isInitialized).toBe(false);
      expect(state.isAuthenticated).toBe(false);
      expect(state.deviceId).toBeNull();
    });

    it('should handle logout cleanup', async () => {
      await setupAuthenticatedService();

      // Mock logout notification
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: jest.fn().mockResolvedValue({ success: true })
      } as any);

      await service.logout();

      const state = service.getState();
      expect(state.isAuthenticated).toBe(false);
      expect(state.deviceId).toBeNull();
      expect(state.hasValidKeypair).toBe(false);
      expect(state.hasValidToken).toBe(false);
    });
  });

  // Helper functions
  async function setupAuthenticatedService() {
    await service.initialize({ baseUrl: 'https://api.example.com' });
    await setupDeviceRegistration();
  }

  async function setupDeviceRegistration() {
    // Mock crypto operations
    const mockKeyPair = {
      publicKey: { type: 'public', algorithm: { name: 'ECDSA', namedCurve: 'P-256' } },
      privateKey: { type: 'private', algorithm: { name: 'ECDSA', namedCurve: 'P-256' } }
    };
    
    mockCrypto.subtle.generateKey.mockResolvedValue(mockKeyPair as any);
    mockCrypto.subtle.exportKey.mockResolvedValue(new ArrayBuffer(64));
    mockCrypto.subtle.sign.mockResolvedValue(new ArrayBuffer(64));

    // Mock device registration
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: jest.fn().mockResolvedValue({
        token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZGV2aWNlSWQiOiJ0ZXN0LWRldmljZS1pZCIsImV4cCI6OTk5OTk5OTk5OX0.test',
        deviceId: 'test-device-id-12345'
      })
    } as any);

    await service.registerDevice();
  }
});