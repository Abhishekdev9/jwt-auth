/**
 * useAuthentication Hook
 * 
 * A custom React hook that provides authentication state management and utilities
 * for working with the JWT authentication system. Simplifies integration of
 * authentication features into React components.
 * 
 * Features:
 * - Reactive authentication state
 * - Automatic service initialization
 * - Error handling and recovery
 * - Loading states management
 * - Event-driven updates
 * - Cleanup on unmount
 * 
 * Requirements: All frontend requirements
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import {
  AuthenticationService,
  AuthenticationState,
  AuthenticationConfig,
  DeviceRegistrationResult,
  createAuthenticationService
} from '../AuthenticationService';

export interface UseAuthenticationOptions {
  config?: AuthenticationConfig;
  autoInitialize?: boolean;
  onStateChange?: (state: AuthenticationState) => void;
  onError?: (error: Error) => void;
}

export interface UseAuthenticationResult {
  // State
  authState: AuthenticationState;
  isLoading: boolean;
  error: Error | null;

  // Service instance
  authService: AuthenticationService;

  // Actions
  initialize: (config?: AuthenticationConfig) => Promise<void>;
  registerDevice: () => Promise<DeviceRegistrationResult>;
  logout: () => Promise<void>;
  rotateKeys: (reason?: string) => Promise<void>;

  // Utilities
  isReady: boolean;
  isAuthenticated: boolean;
  hasValidKeypair: boolean;
  hasValidToken: boolean;
  deviceId: string | null;
  clearError: () => void;
}

/**
 * Custom hook for authentication state management
 */
export function useAuthentication(options: UseAuthenticationOptions = {}): UseAuthenticationResult {
  const {
    config,
    autoInitialize = true,
    onStateChange,
    onError
  } = options;

  // Create service instance (only once)
  const authServiceRef = useRef<AuthenticationService | null>(null);
  if (!authServiceRef.current) {
    authServiceRef.current = createAuthenticationService();
  }
  const authService = authServiceRef.current;

  // Local state
  const [authState, setAuthState] = useState<AuthenticationState>(authService.getState());
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [isInitialized, setIsInitialized] = useState(false);

  // Cleanup flag to prevent state updates after unmount
  const isMountedRef = useRef(true);

  /**
   * Safe state update that checks if component is still mounted
   */
  const safeSetState = useCallback(<T,>(setter: (value: T) => void, value: T) => {
    if (isMountedRef.current) {
      setter(value);
    }
  }, []);

  /**
   * Handles errors with optional callback
   */
  const handleError = useCallback((err: Error) => {
    safeSetState(setError, err);
    if (onError) {
      onError(err);
    }
  }, [onError, safeSetState]);

  /**
   * Clears the current error
   */
  const clearError = useCallback(() => {
    safeSetState(setError, null);
  }, [safeSetState]);

  /**
   * Initializes the authentication service
   */
  const initialize = useCallback(async (initConfig?: AuthenticationConfig) => {
    if (isInitialized) return;

    try {
      safeSetState(setIsLoading, true);
      safeSetState(setError, null);

      const finalConfig = { ...config, ...initConfig };
      await authService.initialize(finalConfig);

      safeSetState(setIsInitialized, true);
    } catch (err) {
      const error = err instanceof Error ? err : new Error('Failed to initialize authentication service');
      handleError(error);
      throw error;
    } finally {
      safeSetState(setIsLoading, false);
    }
  }, [authService, config, isInitialized, handleError, safeSetState]);

  /**
   * Registers a new device
   */
  const registerDevice = useCallback(async (): Promise<DeviceRegistrationResult> => {
    try {
      safeSetState(setIsLoading, true);
      safeSetState(setError, null);

      const result = await authService.registerDevice();
      return result;
    } catch (err) {
      const error = err instanceof Error ? err : new Error('Failed to register device');
      handleError(error);
      throw error;
    } finally {
      safeSetState(setIsLoading, false);
    }
  }, [authService, handleError, safeSetState]);

  /**
   * Logs out the user
   */
  const logout = useCallback(async (): Promise<void> => {
    try {
      safeSetState(setIsLoading, true);
      safeSetState(setError, null);

      await authService.logout();
    } catch (err) {
      const error = err instanceof Error ? err : new Error('Logout failed');
      handleError(error);
      throw error;
    } finally {
      safeSetState(setIsLoading, false);
    }
  }, [authService, handleError, safeSetState]);

  /**
   * Rotates device keys
   */
  const rotateKeys = useCallback(async (reason?: string): Promise<void> => {
    try {
      safeSetState(setIsLoading, true);
      safeSetState(setError, null);

      await authService.rotateDeviceKeys(reason);
    } catch (err) {
      const error = err instanceof Error ? err : new Error('Key rotation failed');
      handleError(error);
      throw error;
    } finally {
      safeSetState(setIsLoading, false);
    }
  }, [authService, handleError, safeSetState]);

  // Subscribe to authentication state changes
  useEffect(() => {
    const unsubscribeState = authService.onStateChange((newState: AuthenticationState) => {
      safeSetState(setAuthState, newState);
      if (onStateChange) {
        onStateChange(newState);
      }
    });

    const unsubscribeError = authService.onError((err: Error) => {
      handleError(err);
    });

    return () => {
      unsubscribeState();
      unsubscribeError();
    };
  }, [authService, onStateChange, handleError, safeSetState]);

  // Auto-initialize if enabled
  useEffect(() => {
    if (autoInitialize && !isInitialized && !isLoading) {
      initialize().catch(() => {
        // Error is already handled by initialize function
      });
    }
  }, [autoInitialize, isInitialized, isLoading, initialize]);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      isMountedRef.current = false;
      // Note: We don't call authService.shutdown() here because the service
      // might be used by other components. The service should be shut down
      // at the application level when appropriate.
    };
  }, []);

  // Derived state
  const isReady = authService.isReady();
  const isAuthenticated = authState.isAuthenticated;
  const hasValidKeypair = authState.hasValidKeypair;
  const hasValidToken = authState.hasValidToken;
  const deviceId = authState.deviceId;

  return {
    // State
    authState,
    isLoading,
    error,

    // Service instance
    authService,

    // Actions
    initialize,
    registerDevice,
    logout,
    rotateKeys,

    // Utilities
    isReady,
    isAuthenticated,
    hasValidKeypair,
    hasValidToken,
    deviceId,
    clearError
  };
}

/**
 * Hook for authentication status only (lightweight)
 */
export function useAuthenticationStatus(authService: AuthenticationService) {
  const [authState, setAuthState] = useState<AuthenticationState>(authService.getState());

  useEffect(() => {
    const unsubscribe = authService.onStateChange(setAuthState);
    return unsubscribe;
  }, [authService]);

  return {
    authState,
    isReady: authService.isReady(),
    isAuthenticated: authState.isAuthenticated,
    hasValidKeypair: authState.hasValidKeypair,
    hasValidToken: authState.hasValidToken,
    deviceId: authState.deviceId
  };
}

/**
 * Hook for making authenticated requests with automatic error handling
 */
export function useAuthenticatedRequest(authService: AuthenticationService) {
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const makeRequest = useCallback(async (url: string, options?: {
    method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
    headers?: Record<string, string>;
    body?: any;
    timeout?: number;
    retryAttempts?: number;
  }) => {
    try {
      setIsLoading(true);
      setError(null);

      const response = await authService.makeAuthenticatedRequest(url, options);
      return response;
    } catch (err) {
      const error = err instanceof Error ? err : new Error('Request failed');
      setError(error);
      throw error;
    } finally {
      setIsLoading(false);
    }
  }, [authService]);

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  return {
    makeRequest,
    isLoading,
    error,
    clearError
  };
}

export default useAuthentication;