// Jest setup file for backend tests
import { TextEncoder, TextDecoder } from 'util';

// Ensure TextEncoder/TextDecoder are available globally
Object.defineProperty(global, 'TextEncoder', {
  value: TextEncoder,
});

Object.defineProperty(global, 'TextDecoder', {
  value: TextDecoder,
});

// Mock crypto module for Node.js environment
import { webcrypto } from 'crypto';
Object.defineProperty(global, 'crypto', {
  value: webcrypto,
});

// Configure fast-check for property-based testing
import fc from 'fast-check';

// Global fast-check configuration
fc.configureGlobal({
  numRuns: 100, // Number of test cases to generate per property
  verbose: false, // Disable verbose output to prevent infinite loops
  seed: 42, // Fixed seed for reproducible tests (can be overridden per test)
  endOnFailure: true, // Stop on first failure for faster debugging
});

// Track all intervals and timeouts for cleanup
const activeIntervals = new Set<NodeJS.Timeout>();
const activeTimeouts = new Set<NodeJS.Timeout>();

// Override setInterval to track intervals
const originalSetInterval = global.setInterval;
global.setInterval = ((callback: any, ms?: number, ...args: any[]) => {
  const interval = originalSetInterval(callback, ms, ...args);
  activeIntervals.add(interval);
  return interval;
}) as typeof setInterval;

// Override clearInterval to untrack intervals
const originalClearInterval = global.clearInterval;
global.clearInterval = (interval: string | number | NodeJS.Timeout | undefined) => {
  if (interval && typeof interval === 'object') {
    activeIntervals.delete(interval as NodeJS.Timeout);
  }
  return originalClearInterval(interval);
};

// Override setTimeout to track timeouts
const originalSetTimeout = global.setTimeout;
global.setTimeout = ((callback: any, ms?: number, ...args: any[]) => {
  const timeout = originalSetTimeout(callback, ms, ...args);
  activeTimeouts.add(timeout);
  return timeout;
}) as typeof setTimeout;

// Override clearTimeout to untrack timeouts
const originalClearTimeout = global.clearTimeout;
global.clearTimeout = (timeout: string | number | NodeJS.Timeout | undefined) => {
  if (timeout && typeof timeout === 'object') {
    activeTimeouts.delete(timeout as NodeJS.Timeout);
  }
  return originalClearTimeout(timeout);
};

// Global cleanup function
const globalCleanup = () => {
  // Clear all active intervals
  for (const interval of activeIntervals) {
    originalClearInterval(interval);
  }
  activeIntervals.clear();

  // Clear all active timeouts
  for (const timeout of activeTimeouts) {
    originalClearTimeout(timeout);
  }
  activeTimeouts.clear();
};

// Clean up after each test
afterEach(() => {
  globalCleanup();
});

// Clean up after all tests
afterAll(() => {
  globalCleanup();
});

// Custom Jest matchers for property-based testing
declare global {
  namespace jest {
    interface Matchers<R> {
      // Add custom matchers here if needed for JWT auth system
      toBeValidJWT(): R;
      toBeValidDeviceSignature(): R;
      toBeWithinTimeWindow(seconds: number): R;
    }
  }
}

// Extend Jest with custom matchers
expect.extend({
  toBeValidJWT(received: string) {
    const jwtRegex = /^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$/;
    const pass = jwtRegex.test(received);
    
    if (pass) {
      return {
        message: () => `expected ${received} not to be a valid JWT format`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected ${received} to be a valid JWT format`,
        pass: false,
      };
    }
  },

  toBeValidDeviceSignature(received: string) {
    // Base64url encoded signature should be at least 64 characters for ECDSA P-256
    const pass = typeof received === 'string' && received.length >= 64;
    
    if (pass) {
      return {
        message: () => `expected ${received} not to be a valid device signature`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected ${received} to be a valid device signature`,
        pass: false,
      };
    }
  },

  toBeWithinTimeWindow(received: number, seconds: number) {
    const now = Date.now();
    const diff = Math.abs(now - received);
    const pass = diff <= seconds * 1000;
    
    if (pass) {
      return {
        message: () => `expected ${received} not to be within ${seconds} seconds of current time`,
        pass: true,
      };
    } else {
      return {
        message: () => `expected ${received} to be within ${seconds} seconds of current time (diff: ${diff}ms)`,
        pass: false,
      };
    }
  },
});

// Global test utilities
export const testUtils = {
  // Generate test device ID
  generateTestDeviceId: () => `test-device-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
  
  // Generate test nonce
  generateTestNonce: () => Math.random().toString(36).substr(2, 16),
  
  // Generate test challenge
  generateTestChallenge: () => Math.random().toString(36).substr(2, 32),
  
  // Wait for async operations
  wait: (ms: number) => new Promise(resolve => setTimeout(resolve, ms)),
  
  // Force cleanup
  forceCleanup: globalCleanup,
};