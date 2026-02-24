// Jest setup file for frontend tests
import { TextEncoder, TextDecoder } from 'util';

// Mock Web Crypto API for testing environment with more realistic implementations
const mockCrypto = {
  getRandomValues: (arr: any) => {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = Math.floor(Math.random() * 256);
    }
    return arr;
  },
  subtle: {
    generateKey: jest.fn().mockImplementation(() => {
      // Generate unique objects for each call
      const keyId = Math.random().toString(36).substr(2, 9);
      return Promise.resolve({
        publicKey: { 
          type: 'public', 
          algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
          _keyId: `pub-${keyId}` // Unique identifier for testing
        },
        privateKey: { 
          type: 'private', 
          algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
          _keyId: `priv-${keyId}` // Unique identifier for testing
        },
      });
    }),
    sign: jest.fn().mockImplementation(() => {
      // Generate unique signature for each call
      const signature = new ArrayBuffer(64);
      const view = new Uint8Array(signature);
      crypto.getRandomValues(view);
      return Promise.resolve(signature);
    }),
    verify: jest.fn().mockResolvedValue(true),
    exportKey: jest.fn().mockImplementation(() => {
      const keyId = Math.random().toString(36).substr(2, 9);
      return Promise.resolve({
        kty: 'EC',
        crv: 'P-256',
        x: `mock-x-${keyId}`,
        y: `mock-y-${keyId}`,
      });
    }),
    importKey: jest.fn().mockImplementation(() => {
      const keyId = Math.random().toString(36).substr(2, 9);
      return Promise.resolve({
        type: 'public',
        algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
        _keyId: `imported-${keyId}`,
      });
    }),
  },
  randomUUID: jest.fn(() => {
    // Generate a proper UUID format for testing
    const hex = '0123456789abcdef';
    let uuid = '';
    for (let i = 0; i < 36; i++) {
      if (i === 8 || i === 13 || i === 18 || i === 23) {
        uuid += '-';
      } else if (i === 14) {
        uuid += '4'; // Version 4 UUID
      } else if (i === 19) {
        uuid += hex[Math.floor(Math.random() * 4) + 8]; // 8, 9, a, or b
      } else {
        uuid += hex[Math.floor(Math.random() * 16)];
      }
    }
    return uuid;
  }),
};

Object.defineProperty(global, 'crypto', {
  value: mockCrypto,
});

// Mock TextEncoder/TextDecoder for Node.js environment
Object.defineProperty(global, 'TextEncoder', {
  value: TextEncoder,
});

Object.defineProperty(global, 'TextDecoder', {
  value: TextDecoder,
});

// Configure fast-check for property-based testing
import fc from 'fast-check';

// Global fast-check configuration
fc.configureGlobal({
  numRuns: 100, // Number of test cases to generate per property
  verbose: true, // Enable verbose output for debugging
  seed: 42, // Fixed seed for reproducible tests (can be overridden per test)
  endOnFailure: true, // Stop on first failure for faster debugging
});

// Custom Jest matchers for frontend testing
declare global {
  namespace jest {
    interface Matchers<R> {
      toBeValidDeviceId(): R;
      toBeValidChallenge(): R;
      toBeValidNonce(): R;
      toBeSecurelyStored(): R;
    }
  }
}

// Extend Jest with custom matchers
expect.extend({
  toBeValidDeviceId(received: string) {
    // Device ID should be a UUID-like string
    const deviceIdRegex = /^[a-zA-Z0-9-_]{8,}$/;
    const pass = deviceIdRegex.test(received);
    
    if (pass) {
      return {
        message: () => `expected ${received} not to be a valid device ID`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected ${received} to be a valid device ID`,
        pass: false,
      };
    }
  },

  toBeValidChallenge(received: string) {
    // Challenge should be a base64url encoded string
    const challengeRegex = /^[A-Za-z0-9-_]{16,}$/;
    const pass = challengeRegex.test(received);
    
    if (pass) {
      return {
        message: () => `expected ${received} not to be a valid challenge`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected ${received} to be a valid challenge`,
        pass: false,
      };
    }
  },

  toBeValidNonce(received: string) {
    // Nonce should be a random string
    const nonceRegex = /^[A-Za-z0-9-_]{8,}$/;
    const pass = nonceRegex.test(received);
    
    if (pass) {
      return {
        message: () => `expected ${received} not to be a valid nonce`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected ${received} to be a valid nonce`,
        pass: false,
      };
    }
  },

  toBeSecurelyStored(received: any) {
    // Check if value is stored in a secure manner (not extractable for private keys)
    const pass = received && typeof received === 'object' && received.extractable === false;
    
    if (pass) {
      return {
        message: () => `expected value not to be securely stored`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected value to be securely stored (non-extractable)`,
        pass: false,
      };
    }
  },
});

// Mock localStorage for secure storage testing
const localStorageMock = {
  getItem: jest.fn(),
  setItem: jest.fn(),
  removeItem: jest.fn(),
  clear: jest.fn(),
};

Object.defineProperty(window, 'localStorage', {
  value: localStorageMock,
});

// Mock sessionStorage
const sessionStorageMock = {
  getItem: jest.fn(),
  setItem: jest.fn(),
  removeItem: jest.fn(),
  clear: jest.fn(),
};

Object.defineProperty(window, 'sessionStorage', {
  value: sessionStorageMock,
});

// Global test utilities for frontend
export const frontendTestUtils = {
  // Reset all mocks
  resetMocks: () => {
    jest.clearAllMocks();
    localStorageMock.getItem.mockClear();
    localStorageMock.setItem.mockClear();
    localStorageMock.removeItem.mockClear();
    localStorageMock.clear.mockClear();
    sessionStorageMock.getItem.mockClear();
    sessionStorageMock.setItem.mockClear();
    sessionStorageMock.removeItem.mockClear();
    sessionStorageMock.clear.mockClear();
  },
  
  // Mock successful crypto operations
  mockSuccessfulCrypto: () => {
    mockCrypto.subtle.generateKey.mockImplementation(() => {
      const keyId = Math.random().toString(36).substr(2, 9);
      return Promise.resolve({
        publicKey: { 
          type: 'public', 
          algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
          _keyId: `pub-${keyId}`
        },
        privateKey: { 
          type: 'private', 
          algorithm: { name: 'ECDSA', namedCurve: 'P-256' },
          _keyId: `priv-${keyId}`
        },
      });
    });
    mockCrypto.subtle.sign.mockImplementation(() => {
      const signature = new ArrayBuffer(64);
      const view = new Uint8Array(signature);
      crypto.getRandomValues(view);
      return Promise.resolve(signature);
    });
    mockCrypto.subtle.verify.mockResolvedValue(true);
  },
  
  // Mock failed crypto operations
  mockFailedCrypto: () => {
    mockCrypto.subtle.generateKey.mockRejectedValue(new Error('Crypto operation failed'));
    mockCrypto.subtle.sign.mockRejectedValue(new Error('Signing failed'));
    mockCrypto.subtle.verify.mockResolvedValue(false);
  },
};