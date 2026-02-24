/**
 * AuthenticationService - Main authentication service
 * 
 * FLOW:
 * 1. initialize() - Setup with server URL
 * 2. registerDevice() - Register and get token
 * 3. makeAuthenticatedRequest() - Make secure requests
 * 4. logout() - Clear everything
 */

import { DeviceKeypairManager, createDeviceKeypairManager } from './DeviceKeypairManager';
import { SecureStorage, createSecureStorage } from './SecureStorage';
import { RequestSigner, createRequestSigner } from './RequestSigner';
import { ChallengeRequester, createChallengeRequester } from './ChallengeRequester';

// Simple state - what you need to know
export interface AuthenticationState {
  isInitialized: boolean;
  isAuthenticated: boolean;
  deviceId: string | null;
  hasValidKeypair: boolean;
  hasValidToken: boolean;
  tokenExpiresAt: Date | null;
  keyRotationHistory: Array<{ rotatedAt: Date; reason: string }>;
  lastError: string | null;
}

// Simple config - just the basics
export interface AuthenticationConfig {
  baseUrl?: string;
  enableLogging?: boolean;
}

export interface AuthenticatedRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  headers?: Record<string, string>;
  body?: any;
  timeout?: number;
  retryAttempts?: number;
}

export interface DeviceRegistrationResult {
  deviceId: string;
  jwtToken: string;
  publicKey: string;
  registeredAt: Date;
}

// Main service interface
export interface AuthenticationService {
  // Setup
  initialize(config?: AuthenticationConfig): Promise<void>;

  // Core actions
  registerDevice(): Promise<DeviceRegistrationResult>;
  makeAuthenticatedRequest(url: string, options?: AuthenticatedRequestOptions): Promise<Response>;
  logout(): Promise<void>;
  rotateDeviceKeys(reason?: string): Promise<void>;

  // State
  getState(): AuthenticationState;
  isReady(): boolean;
  getDeviceId(): string | null;
  getJWTToken(): string | null;

  // Event handlers
  onStateChange(callback: (state: AuthenticationState) => void): () => void;
  onError(callback: (error: Error) => void): () => void;
}

/**
 * Simple Authentication Service Implementation
 */
export class ComprehensiveAuthenticationService implements AuthenticationService {
  // Core components
  private keypairManager: DeviceKeypairManager;
  private secureStorage: SecureStorage;
  private requestSigner: RequestSigner;
  private challengeRequester: ChallengeRequester;

  // Simple config and state
  private config: { baseUrl: string; enableLogging: boolean };
  private state: AuthenticationState;
  private stateChangeCallbacks: Array<(state: AuthenticationState) => void> = [];
  private errorCallbacks: Array<(error: Error) => void> = [];

  constructor() {
    this.config = { baseUrl: '', enableLogging: false };
    this.state = {
      isInitialized: false,
      isAuthenticated: false,
      deviceId: null,
      hasValidKeypair: false,
      hasValidToken: false,
      tokenExpiresAt: null,
      keyRotationHistory: [],
      lastError: null
    };

    this.keypairManager = createDeviceKeypairManager();
    this.secureStorage = createSecureStorage();
    this.requestSigner = createRequestSigner(this.keypairManager);
    this.challengeRequester = createChallengeRequester();
  }

  /**
   * STEP 1: Initialize - Setup with server URL
   */
  async initialize(config: AuthenticationConfig = {}): Promise<void> {
    this.config.baseUrl = config.baseUrl || '';
    this.config.enableLogging = config.enableLogging || false;
    this.challengeRequester = createChallengeRequester(this.config.baseUrl);

    this.updateState({ isInitialized: true });
    this.log('Initialized');
  }

  /**
   * Get current state
   */
  getState(): AuthenticationState {
    return { ...this.state };
  }

  /**
   * STEP 2: Register Device - Get your credentials
   */
  async registerDevice(): Promise<DeviceRegistrationResult> {
    this.log('Registering device...');

    // Generate keypair
    const keypair = await this.keypairManager.generateKeypair();

    // Export public key
    const publicKeyData = await crypto.subtle.exportKey('spki', keypair.publicKey);
    const publicKeyPEM = this.arrayBufferToPEM(publicKeyData, 'PUBLIC KEY');

    // Register with backend
    const response = await fetch(`${this.config.baseUrl}/api/auth/register-device`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ publicKey: publicKeyPEM })
    });

    if (!response.ok) {
      throw new Error(`Registration failed: ${response.status}`);
    }

    const data = await response.json();
    const result = data.data || data;
    const token = typeof result.token === 'string' ? result.token : result.token.token;
    const deviceId = result.deviceId;

    // Save credentials
    this.secureStorage.storeJWT(token);
    this.secureStorage.storeDeviceId(deviceId);

    this.updateState({
      isAuthenticated: true,
      deviceId,
      hasValidKeypair: true,
      hasValidToken: true,
      tokenExpiresAt: this.extractTokenExpiration(token),
      lastError: null
    });
    this.log('Registration complete');

    return { deviceId, jwtToken: token, publicKey: publicKeyPEM, registeredAt: new Date() };
  }

  /**
   * Rotates device keys with proper cleanup
   * Requirements: 1.3
   */
  async rotateDeviceKeys(reason: string = 'Manual rotation'): Promise<void> {
    try {
      this.log(`Starting key rotation: ${reason}`);

      // Rotate the keypair
      const newKeypair = await this.keypairManager.rotateKeypair(reason);

      // Export new public key in SPKI format (for PEM conversion)
      const publicKeyData = await crypto.subtle.exportKey('spki', newKeypair.publicKey);
      const publicKeyPEM = this.arrayBufferToPEM(publicKeyData, 'PUBLIC KEY');

      // Get current JWT for authentication
      const currentToken = this.secureStorage.getJWT();
      if (!currentToken) {
        throw new Error('No valid JWT token available for key rotation');
      }

      // Update device key on backend
      const response = await fetch(`${this.config.baseUrl}/api/auth/rotate-key`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'Authorization': `Bearer ${currentToken}`
        },
        body: JSON.stringify({
          deviceId: newKeypair.deviceId,
          newPublicKey: publicKeyPEM,
          reason
        })
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`Key rotation failed: HTTP ${response.status} - ${errorText}`);
      }

      // Update storage with new device ID
      this.secureStorage.storeDeviceId(newKeypair.deviceId);

      // Update state
      this.updateState({
        deviceId: newKeypair.deviceId,
        hasValidKeypair: true,
        keyRotationHistory: [...this.state.keyRotationHistory, { rotatedAt: new Date(), reason }],
        lastError: null
      });

      this.log(`Key rotation completed successfully: ${newKeypair.deviceId}`);
    } catch (error) {
      const errorMessage = `Key rotation failed: ${error instanceof Error ? error.message : 'Unknown error'}`;
      this.handleError(new Error(errorMessage));
      throw error;
    }
  }

  /**
   * STEP 4: Logout - Clear everything
   */
  async logout(): Promise<void> {
    try {
      this.log('Starting logout...');

      // Clear all authentication data
      this.keypairManager.clearKeypair();
      this.secureStorage.clearAll();

      // Update state
      this.updateState({
        isAuthenticated: false,
        deviceId: null,
        hasValidKeypair: false,
        hasValidToken: false,
        tokenExpiresAt: null,
        keyRotationHistory: [],
        lastError: null
      });

      this.log('Logout completed successfully');
    } catch (error) {
      const errorMessage = `Logout failed: ${error instanceof Error ? error.message : 'Unknown error'}`;
      this.handleError(new Error(errorMessage));
    }
  }

  /**
   * STEP 3: Make Authenticated Request - The main function!
   */
  async makeAuthenticatedRequest(url: string, options: AuthenticatedRequestOptions = {}): Promise<Response> {
    const { method = 'GET', headers = {}, body } = options;

    // Get JWT token
    const token = this.secureStorage.getJWT();
    if (!token) throw new Error('Not authenticated');

    // Request challenge
    this.log('Requesting challenge...');
    const challengeData = await this.challengeRequester.requestChallenge();

    // Sign request
    this.log('Signing request...');
    const authHeaders = await this.requestSigner.signRequest(challengeData, body, token);

    // Make request
    const fullUrl = url.startsWith('http') ? url : `${this.config.baseUrl}${url}`;

    return fetch(fullUrl, {
      method,
      headers: { 'Content-Type': 'application/json', ...headers, ...authHeaders },
      ...(body && { body: JSON.stringify(body) })
    });
  }

  /**
   * Checks if the service is ready to make authenticated requests
   */
  isReady(): boolean {
    return this.state.isInitialized &&
      this.state.isAuthenticated &&
      this.keypairManager.isKeypairValid() &&
      this.secureStorage.getJWT() !== null;
  }

  /**
   * Gets the current device ID
   */
  getDeviceId(): string | null {
    return this.state.deviceId;
  }

  /**
   * Gets the current JWT token
   */
  getJWTToken(): string | null {
    return this.secureStorage.getJWT();
  }

  /**
   * Registers a callback for state changes
   */
  onStateChange(callback: (state: AuthenticationState) => void): () => void {
    this.stateChangeCallbacks.push(callback);
    return () => {
      const index = this.stateChangeCallbacks.indexOf(callback);
      if (index > -1) {
        this.stateChangeCallbacks.splice(index, 1);
      }
    };
  }

  /**
   * Registers a callback for errors
   */
  onError(callback: (error: Error) => void): () => void {
    this.errorCallbacks.push(callback);
    return () => {
      const index = this.errorCallbacks.indexOf(callback);
      if (index > -1) {
        this.errorCallbacks.splice(index, 1);
      }
    };
  }

  /**
   * Updates the authentication state and notifies callbacks
   */
  private updateState(updates: Partial<AuthenticationState>): void {
    this.state = { ...this.state, ...updates };

    // Notify state change callbacks
    this.stateChangeCallbacks.forEach(callback => {
      try {
        callback(this.state);
      } catch (error) {
        this.log(`State change callback error: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    });
  }

  /**
   * Handles errors and notifies error callbacks
   */
  private handleError(error: Error): void {
    this.updateState({ lastError: error.message });

    // Notify error callbacks
    this.errorCallbacks.forEach(callback => {
      try {
        callback(error);
      } catch (callbackError) {
        this.log(`Error callback error: ${callbackError instanceof Error ? callbackError.message : 'Unknown error'}`);
      }
    });
  }

  /**
   * Extracts token expiration date
   */
  private extractTokenExpiration(token: string): Date | null {
    try {
      const payload = this.parseJWTPayload(token);
      return payload.exp ? new Date(payload.exp * 1000) : null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Parses JWT payload
   */
  private parseJWTPayload(token: string): any {
    const parts = token.split('.');
    if (parts.length !== 3) throw new Error('Invalid JWT format');

    const payloadPart = parts[1];
    if (!payloadPart) throw new Error('Invalid JWT payload');

    const decoded = atob(payloadPart.replace(/-/g, '+').replace(/_/g, '/'));
    return JSON.parse(decoded);
  }



  /**
   * Logs messages if logging is enabled
   */
  private log(message: string): void {
    if (this.config.enableLogging) {
      console.log(`[AuthenticationService] ${new Date().toISOString()}: ${message}`);
    }
  }

  /**
   * Converts ArrayBuffer to PEM format string
   */
  private arrayBufferToPEM(buffer: ArrayBuffer, type: string): string {
    const base64 = btoa(String.fromCharCode(...new Uint8Array(buffer)));
    const lines = base64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${type}-----\n${lines.join('\n')}\n-----END ${type}-----`;
  }
}

/**
 * Factory function to create an AuthenticationService instance
 */
export function createAuthenticationService(): AuthenticationService {
  return new ComprehensiveAuthenticationService();
}

