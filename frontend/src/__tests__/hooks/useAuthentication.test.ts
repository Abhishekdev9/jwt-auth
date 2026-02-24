/**
 * useAuthentication Hook Tests
 * 
 * Unit tests for the useAuthentication custom React hook, testing state management,
 * service integration, error handling, and lifecycle management.
 */

import { renderHook, act, waitFor } from '@testing-library/react';
import useAuthentication from '../../hooks/useAuthentication';
import { AuthenticationService, AuthenticationState, DeviceRegistrationResult } from '../../AuthenticationService';

// Mock the AuthenticationService factory
jest.mock('../../AuthenticationService', () => ({
  createAuthenticationService: jest.fn()
}));

const mockCreateAuthenticationService = require('../../AuthenticationService').createAuthenticationService as jest.Mock;

// Mock AuthenticationService
const mockAuthService: jest.Mocked<AuthenticationService> = {
  initialize: jest.fn(),
  shutdown: jest.fn(),
  getState: jest.fn(),
  registerDevice: jest.fn(),
  rotateDeviceKeys: jest.fn(),
  authenticate: jest.fn(),
  refreshToken: jest.fn(),
  logout: jest.fn(),
  makeAuthenticatedRequest: jest.fn(),
  isReady: jest.fn(),
  getDeviceId: jest.fn(),
  getJWTToken: jest.fn(),
  onStateChange: jest.fn(),
  onError: jest.fn()
};

// Mock callbacks
let mockStateChangeCallback: (state: AuthenticationState) => void = () => {};
let mockErrorCallback: (error: Error) => void = () => {};

const defaultAuthState: AuthenticationState = {
  isAuthenticated: false,
  isInitialized: false,
  deviceId: null,
  hasValidKeypair: false,
  hasValidToken: false,
  lastError: null,
  tokenExpiresAt: null,
  keyRotationHistory: []
};

beforeEach(() => {
  jest.clearAllMocks();
  
  // Setup mock service factory
  mockCreateAuthenticationService.mockReturnValue(mockAuthService);
  
  // Setup mock callbacks
  mockAuthService.onStateChange.mockImplementation((callback) => {
    mockStateChangeCallback = callback;
    return () => {}; // unsubscribe function
  });
  
  mockAuthService.onError.mockImplementation((callback) => {
    mockErrorCallback = callback;
    return () => {}; // unsubscribe function
  });
  
  // Default state
  mockAuthService.getState.mockReturnValue(defaultAuthState);
  mockAuthService.isReady.mockReturnValue(false);
});

describe('useAuthentication Hook', () => {
  describe('Initialization', () => {
    it('creates authentication service on first render', () => {
      renderHook(() => useAuthentication());
      
      expect(mockCreateAuthenticationService).toHaveBeenCalledTimes(1);
    });

    it('reuses same service instance across re-renders', () => {
      const { rerender } = renderHook(() => useAuthentication());
      
      rerender();
      rerender();
      
      expect(mockCreateAuthenticationService).toHaveBeenCalledTimes(1);
    });

    it('subscribes to state changes on mount', () => {
      renderHook(() => useAuthentication());
      
      expect(mockAuthService.onStateChange).toHaveBeenCalledWith(expect.any(Function));
      expect(mockAuthService.onError).toHaveBeenCalledWith(expect.any(Function));
    });

    it('auto-initializes by default', async () => {
      mockAuthService.initialize.mockResolvedValue();
      
      renderHook(() => useAuthentication());
      
      await waitFor(() => {
        expect(mockAuthService.initialize).toHaveBeenCalledWith({});
      });
    });

    it('does not auto-initialize when disabled', () => {
      renderHook(() => useAuthentication({ autoInitialize: false }));
      
      expect(mockAuthService.initialize).not.toHaveBeenCalled();
    });

    it('passes configuration to initialize', async () => {
      const config = { baseUrl: 'https://api.example.com', enableLogging: false };
      mockAuthService.initialize.mockResolvedValue();
      
      renderHook(() => useAuthentication({ config }));
      
      await waitFor(() => {
        expect(mockAuthService.initialize).toHaveBeenCalledWith(config);
      });
    });
  });

  describe('State Management', () => {
    it('returns initial auth state', () => {
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      expect(result.current.authState).toEqual(defaultAuthState);
      expect(result.current.isLoading).toBe(false);
      expect(result.current.error).toBe(null);
    });

    it('updates state when auth service state changes', () => {
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      const newState: AuthenticationState = {
        ...defaultAuthState,
        isAuthenticated: true,
        deviceId: 'test-device-123'
      };
      
      act(() => {
        mockStateChangeCallback(newState);
      });
      
      expect(result.current.authState).toEqual(newState);
    });

    it('updates derived state properties', () => {
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      mockAuthService.isReady.mockReturnValue(true);
      const newState: AuthenticationState = {
        ...defaultAuthState,
        isAuthenticated: true,
        hasValidKeypair: true,
        hasValidToken: true,
        deviceId: 'test-device-123'
      };
      
      act(() => {
        mockStateChangeCallback(newState);
      });
      
      expect(result.current.isReady).toBe(true);
      expect(result.current.isAuthenticated).toBe(true);
      expect(result.current.hasValidKeypair).toBe(true);
      expect(result.current.hasValidToken).toBe(true);
      expect(result.current.deviceId).toBe('test-device-123');
    });
  });

  describe('Actions', () => {
    describe('initialize', () => {
      it('calls service initialize and updates loading state', async () => {
        mockAuthService.initialize.mockResolvedValue();
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        expect(result.current.isLoading).toBe(false);
        
        const initializePromise = act(async () => {
          await result.current.initialize();
        });
        
        await initializePromise;
        
        expect(mockAuthService.initialize).toHaveBeenCalledWith({});
        expect(result.current.isLoading).toBe(false);
      });

      it('handles initialization errors', async () => {
        const error = new Error('Initialization failed');
        mockAuthService.initialize.mockRejectedValue(error);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        await act(async () => {
          try {
            await result.current.initialize();
          } catch (e) {
            // Expected to throw
          }
        });
        
        expect(result.current.error).toEqual(error);
      });
    });

    describe('registerDevice', () => {
      it('calls service registerDevice and returns result', async () => {
        const mockResult: DeviceRegistrationResult = {
          deviceId: 'new-device-123',
          jwtToken: 'mock-jwt-token',
          publicKey: 'mock-public-key',
          registeredAt: new Date()
        };
        
        mockAuthService.registerDevice.mockResolvedValue(mockResult);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        let registrationResult: DeviceRegistrationResult | undefined;
        
        await act(async () => {
          registrationResult = await result.current.registerDevice();
        });
        
        expect(mockAuthService.registerDevice).toHaveBeenCalledTimes(1);
        expect(registrationResult).toEqual(mockResult);
      });

      it('handles registration errors', async () => {
        const error = new Error('Registration failed');
        mockAuthService.registerDevice.mockRejectedValue(error);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        await act(async () => {
          try {
            await result.current.registerDevice();
          } catch (e) {
            // Expected to throw
          }
        });
        
        expect(result.current.error).toEqual(error);
      });
    });

    describe('authenticate', () => {
      it('calls service authenticate and returns result', async () => {
        mockAuthService.authenticate.mockResolvedValue(true);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        let authResult: boolean | undefined;
        
        await act(async () => {
          authResult = await result.current.authenticate();
        });
        
        expect(mockAuthService.authenticate).toHaveBeenCalledTimes(1);
        expect(authResult).toBe(true);
      });

      it('handles authentication failure', async () => {
        mockAuthService.authenticate.mockResolvedValue(false);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        let authResult: boolean | undefined;
        
        await act(async () => {
          authResult = await result.current.authenticate();
        });
        
        expect(authResult).toBe(false);
      });
    });

    describe('logout', () => {
      it('calls service logout', async () => {
        mockAuthService.logout.mockResolvedValue();
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        await act(async () => {
          await result.current.logout();
        });
        
        expect(mockAuthService.logout).toHaveBeenCalledTimes(1);
      });

      it('handles logout errors', async () => {
        const error = new Error('Logout failed');
        mockAuthService.logout.mockRejectedValue(error);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        await act(async () => {
          try {
            await result.current.logout();
          } catch (e) {
            // Expected to throw
          }
        });
        
        expect(result.current.error).toEqual(error);
      });
    });

    describe('rotateKeys', () => {
      it('calls service rotateDeviceKeys with reason', async () => {
        mockAuthService.rotateDeviceKeys.mockResolvedValue();
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        await act(async () => {
          await result.current.rotateKeys('Test rotation');
        });
        
        expect(mockAuthService.rotateDeviceKeys).toHaveBeenCalledWith('Test rotation');
      });
    });

    describe('refreshToken', () => {
      it('calls service refreshToken and returns result', async () => {
        mockAuthService.refreshToken.mockResolvedValue(true);
        
        const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
        
        let refreshResult: boolean | undefined;
        
        await act(async () => {
          refreshResult = await result.current.refreshToken();
        });
        
        expect(mockAuthService.refreshToken).toHaveBeenCalledTimes(1);
        expect(refreshResult).toBe(true);
      });
    });
  });

  describe('Error Handling', () => {
    it('handles service errors through callback', () => {
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      const error = new Error('Service error');
      
      act(() => {
        mockErrorCallback(error);
      });
      
      expect(result.current.error).toEqual(error);
    });

    it('calls onError callback when provided', () => {
      const onError = jest.fn();
      renderHook(() => useAuthentication({ onError, autoInitialize: false }));
      
      const error = new Error('Service error');
      
      act(() => {
        mockErrorCallback(error);
      });
      
      expect(onError).toHaveBeenCalledWith(error);
    });

    it('clears error when clearError is called', () => {
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      // Set an error
      const error = new Error('Test error');
      act(() => {
        mockErrorCallback(error);
      });
      
      expect(result.current.error).toEqual(error);
      
      // Clear the error
      act(() => {
        result.current.clearError();
      });
      
      expect(result.current.error).toBe(null);
    });
  });

  describe('Callbacks', () => {
    it('calls onStateChange callback when state changes', () => {
      const onStateChange = jest.fn();
      renderHook(() => useAuthentication({ onStateChange, autoInitialize: false }));
      
      const newState: AuthenticationState = {
        ...defaultAuthState,
        isAuthenticated: true
      };
      
      act(() => {
        mockStateChangeCallback(newState);
      });
      
      expect(onStateChange).toHaveBeenCalledWith(newState);
    });
  });

  describe('Loading States', () => {
    it('sets loading state during async operations', async () => {
      let resolveInitialize: () => void;
      const initializePromise = new Promise<void>((resolve) => {
        resolveInitialize = resolve;
      });
      
      mockAuthService.initialize.mockReturnValue(initializePromise);
      
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      // Start initialization
      act(() => {
        result.current.initialize();
      });
      
      // Should be loading
      expect(result.current.isLoading).toBe(true);
      
      // Resolve initialization
      await act(async () => {
        resolveInitialize();
        await initializePromise;
      });
      
      // Should no longer be loading
      expect(result.current.isLoading).toBe(false);
    });
  });

  describe('Cleanup', () => {
    it('prevents state updates after unmount', () => {
      const { result, unmount } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      unmount();
      
      // Try to trigger state change after unmount
      const newState: AuthenticationState = {
        ...defaultAuthState,
        isAuthenticated: true
      };
      
      act(() => {
        mockStateChangeCallback(newState);
      });
      
      // State should not have updated (component is unmounted)
      // This test mainly ensures no errors are thrown
    });
  });

  describe('Service Instance', () => {
    it('provides access to auth service instance', () => {
      const { result } = renderHook(() => useAuthentication({ autoInitialize: false }));
      
      expect(result.current.authService).toBe(mockAuthService);
    });
  });
});