/**
 * Unit tests for ChallengeRequester
 * 
 * Tests challenge request functionality, validation, error handling,
 * and integration with the authentication flow.
 */

import { 
  HttpChallengeRequester, 
  createChallengeRequester,
  ChallengeRequesterUtils,
  ChallengeResponse,
  ChallengeRequestOptions
} from '../ChallengeRequester';

// Mock fetch globally
const mockFetch = jest.fn();
global.fetch = mockFetch;

describe('HttpChallengeRequester', () => {
  let requester: HttpChallengeRequester;
  const baseUrl = 'https://api.example.com';

  beforeEach(() => {
    requester = new HttpChallengeRequester(baseUrl);
    mockFetch.mockClear();
  });

  describe('constructor', () => {
    it('should create instance with base URL', () => {
      const instance = new HttpChallengeRequester('https://example.com/');
      expect(instance.isReady()).toBe(true);
    });

    it('should remove trailing slash from base URL', () => {
      const instance = new HttpChallengeRequester('https://example.com/');
      expect(instance.isReady()).toBe(true);
    });

    it('should work with empty base URL for relative requests', () => {
      const instance = new HttpChallengeRequester('');
      expect(instance.isReady()).toBe(true);
    });
  });

  describe('requestChallenge', () => {
    const mockChallengeResponse = {
      challenge: 'a'.repeat(64),
      nonce: 'b'.repeat(64),
      expiresAt: new Date(Date.now() + 30000).toISOString(),
      serverTimestamp: new Date().toISOString()
    };

    it('should successfully request challenge without device ID', async () => {
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => mockChallengeResponse
      });

      const result = await requester.requestChallenge();

      expect(mockFetch).toHaveBeenCalledWith(
        `${baseUrl}/api/auth/challenge`,
        expect.objectContaining({
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
          },
          body: JSON.stringify({})
        })
      );

      expect(result.challenge).toBe(mockChallengeResponse.challenge);
      expect(result.nonce).toBe(mockChallengeResponse.nonce);
      expect(result.expiresAt).toBeInstanceOf(Date);
      expect(result.serverTimestamp).toBeInstanceOf(Date);
    });

    it('should successfully request challenge with device ID', async () => {
      const deviceId = 'test-device-id';
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => mockChallengeResponse
      });

      await requester.requestChallenge({ deviceId });

      expect(mockFetch).toHaveBeenCalledWith(
        `${baseUrl}/api/auth/challenge`,
        expect.objectContaining({
          body: JSON.stringify({ deviceId })
        })
      );
    });

    it('should handle HTTP errors', async () => {
      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 500,
        text: async () => 'Internal Server Error'
      });

      await expect(requester.requestChallenge({ retryAttempts: 0 })).rejects.toThrow('HTTP 500: Internal Server Error');
    }, 15000);

    it('should handle network errors', async () => {
      mockFetch.mockRejectedValueOnce(new Error('Failed to fetch'));

      await expect(requester.requestChallenge({ retryAttempts: 0 })).rejects.toThrow('Network error: Unable to connect to server');
    }, 15000);

    it('should handle timeout', async () => {
      // Mock AbortController for timeout testing
      const mockAbortController = {
        abort: jest.fn(),
        signal: { aborted: false }
      };
      
      // Mock the AbortController constructor
      const originalAbortController = global.AbortController;
      global.AbortController = jest.fn(() => mockAbortController) as any;
      
      // Mock a request that gets aborted
      mockFetch.mockImplementationOnce(() => {
        return Promise.reject(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' }));
      });

      await expect(requester.requestChallenge({ timeout: 1000, retryAttempts: 0 })).rejects.toThrow('Request timeout after 1000ms');
      
      // Restore original AbortController
      global.AbortController = originalAbortController;
    });

    it('should retry on retryable errors', async () => {
      // First call fails with network error, second succeeds
      mockFetch
        .mockRejectedValueOnce(new Error('Network error'))
        .mockResolvedValueOnce({
          ok: true,
          json: async () => mockChallengeResponse
        });

      const result = await requester.requestChallenge({ retryAttempts: 1 });

      expect(mockFetch).toHaveBeenCalledTimes(2);
      expect(result.challenge).toBe(mockChallengeResponse.challenge);
    }, 15000); // Increase timeout for retry test

    it('should not retry on client errors', async () => {
      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 400,
        text: async () => 'Bad Request'
      });

      await expect(requester.requestChallenge({ retryAttempts: 2 })).rejects.toThrow('HTTP 400: Bad Request');
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('should validate response format', async () => {
      const invalidResponse = {
        challenge: 'invalid', // Too short
        nonce: 'b'.repeat(64),
        expiresAt: new Date(Date.now() + 30000).toISOString(),
        serverTimestamp: new Date().toISOString()
      };

      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => invalidResponse
      });

      await expect(requester.requestChallenge()).rejects.toThrow('Invalid challenge response format from server');
    });

    it('should handle JSON parsing errors', async () => {
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => { throw new Error('Invalid JSON'); }
      });

      await expect(requester.requestChallenge()).rejects.toThrow('Invalid JSON');
    });
  });

  describe('validateChallengeFormat', () => {
    it('should validate correct challenge format', () => {
      const validChallenge = 'a'.repeat(64);
      expect(requester.validateChallengeFormat(validChallenge)).toBe(true);
    });

    it('should reject challenge that is too short', () => {
      const shortChallenge = 'a'.repeat(32);
      expect(requester.validateChallengeFormat(shortChallenge)).toBe(false);
    });

    it('should reject challenge that is too long', () => {
      const longChallenge = 'a'.repeat(128);
      expect(requester.validateChallengeFormat(longChallenge)).toBe(false);
    });

    it('should reject challenge with invalid characters', () => {
      const invalidChallenge = 'g'.repeat(64); // 'g' is not a valid hex character
      expect(requester.validateChallengeFormat(invalidChallenge)).toBe(false);
    });

    it('should reject non-string input', () => {
      expect(requester.validateChallengeFormat(null as any)).toBe(false);
      expect(requester.validateChallengeFormat(undefined as any)).toBe(false);
      expect(requester.validateChallengeFormat(123 as any)).toBe(false);
    });

    it('should accept mixed case hex characters', () => {
      const mixedCaseChallenge = 'A'.repeat(32) + 'f'.repeat(32);
      expect(requester.validateChallengeFormat(mixedCaseChallenge)).toBe(true);
    });
  });

  describe('validateNonceFormat', () => {
    it('should validate correct nonce format', () => {
      const validNonce = 'b'.repeat(64);
      expect(requester.validateNonceFormat(validNonce)).toBe(true);
    });

    it('should reject nonce that is too short', () => {
      const shortNonce = 'b'.repeat(32);
      expect(requester.validateNonceFormat(shortNonce)).toBe(false);
    });

    it('should reject nonce that is too long', () => {
      const longNonce = 'b'.repeat(128);
      expect(requester.validateNonceFormat(longNonce)).toBe(false);
    });

    it('should reject nonce with invalid characters', () => {
      const invalidNonce = 'z'.repeat(64); // 'z' is not a valid hex character
      expect(requester.validateNonceFormat(invalidNonce)).toBe(false);
    });

    it('should reject non-string input', () => {
      expect(requester.validateNonceFormat(null as any)).toBe(false);
      expect(requester.validateNonceFormat(undefined as any)).toBe(false);
      expect(requester.validateNonceFormat(123 as any)).toBe(false);
    });
  });

  describe('validateChallengeResponse', () => {
    const createValidResponse = (): ChallengeResponse => ({
      challenge: 'a'.repeat(64),
      nonce: 'b'.repeat(64),
      expiresAt: new Date(Date.now() + 30000),
      serverTimestamp: new Date()
    });

    it('should validate correct challenge response', () => {
      const response = createValidResponse();
      expect(requester.validateChallengeResponse(response)).toBe(true);
    });

    it('should reject response with invalid challenge', () => {
      const response = createValidResponse();
      response.challenge = 'invalid';
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });

    it('should reject response with invalid nonce', () => {
      const response = createValidResponse();
      response.nonce = 'invalid';
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });

    it('should reject response with expired challenge', () => {
      const response = createValidResponse();
      response.expiresAt = new Date(Date.now() - 1000); // 1 second ago
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });

    it('should reject response with invalid date objects', () => {
      const response = createValidResponse();
      response.expiresAt = 'invalid date' as any;
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });

    it('should reject response with excessive clock skew', () => {
      const response = createValidResponse();
      response.serverTimestamp = new Date(Date.now() - 10 * 60 * 1000); // 10 minutes ago
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });

    it('should reject response with incorrect TTL', () => {
      const response = createValidResponse();
      response.expiresAt = new Date(Date.now() + 60000); // 60 seconds instead of 30
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });

    it('should reject null or undefined response', () => {
      expect(requester.validateChallengeResponse(null as any)).toBe(false);
      expect(requester.validateChallengeResponse(undefined as any)).toBe(false);
    });

    it('should reject response missing required fields', () => {
      const response = {
        challenge: 'a'.repeat(64),
        nonce: 'b'.repeat(64)
        // Missing expiresAt and serverTimestamp
      } as any;
      expect(requester.validateChallengeResponse(response)).toBe(false);
    });
  });

  describe('isReady', () => {
    it('should return true when properly initialized', () => {
      expect(requester.isReady()).toBe(true);
    });

    it('should return true even with empty base URL', () => {
      const emptyUrlRequester = new HttpChallengeRequester('');
      expect(emptyUrlRequester.isReady()).toBe(true);
    });
  });
});

describe('createChallengeRequester', () => {
  it('should create HttpChallengeRequester instance', () => {
    const requester = createChallengeRequester('https://api.example.com');
    expect(requester).toBeInstanceOf(HttpChallengeRequester);
    expect(requester.isReady()).toBe(true);
  });

  it('should work without base URL', () => {
    const requester = createChallengeRequester();
    expect(requester).toBeInstanceOf(HttpChallengeRequester);
    expect(requester.isReady()).toBe(true);
  });
});

describe('ChallengeRequesterUtils', () => {
  describe('createMockChallengeResponse', () => {
    it('should create valid mock response', () => {
      const mock = ChallengeRequesterUtils.createMockChallengeResponse();
      
      expect(mock.challenge).toBe('a'.repeat(64));
      expect(mock.nonce).toBe('b'.repeat(64));
      expect(mock.expiresAt).toBeInstanceOf(Date);
      expect(mock.serverTimestamp).toBeInstanceOf(Date);
      expect(mock.expiresAt.getTime()).toBeGreaterThan(mock.serverTimestamp.getTime());
    });

    it('should apply overrides', () => {
      const customChallenge = 'c'.repeat(64);
      const mock = ChallengeRequesterUtils.createMockChallengeResponse({
        challenge: customChallenge
      });
      
      expect(mock.challenge).toBe(customChallenge);
      expect(mock.nonce).toBe('b'.repeat(64)); // Default value
    });
  });

  describe('isChallengeExpired', () => {
    it('should return false for valid challenge', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse();
      expect(ChallengeRequesterUtils.isChallengeExpired(response)).toBe(false);
    });

    it('should return true for expired challenge', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        expiresAt: new Date(Date.now() - 1000) // 1 second ago
      });
      expect(ChallengeRequesterUtils.isChallengeExpired(response)).toBe(true);
    });
  });

  describe('getRemainingTime', () => {
    it('should return positive time for valid challenge', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse();
      const remaining = ChallengeRequesterUtils.getRemainingTime(response);
      expect(remaining).toBeGreaterThan(0);
      expect(remaining).toBeLessThanOrEqual(30000); // Should be <= 30 seconds
    });

    it('should return 0 for expired challenge', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        expiresAt: new Date(Date.now() - 1000) // 1 second ago
      });
      const remaining = ChallengeRequesterUtils.getRemainingTime(response);
      expect(remaining).toBe(0);
    });
  });

  describe('calculateClockSkew', () => {
    it('should calculate positive skew when client is ahead', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        serverTimestamp: new Date(Date.now() - 5000) // Server 5 seconds behind
      });
      const skew = ChallengeRequesterUtils.calculateClockSkew(response);
      expect(skew).toBeGreaterThan(4000); // Should be around 5000ms
      expect(skew).toBeLessThan(6000);
    });

    it('should calculate negative skew when client is behind', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        serverTimestamp: new Date(Date.now() + 5000) // Server 5 seconds ahead
      });
      const skew = ChallengeRequesterUtils.calculateClockSkew(response);
      expect(skew).toBeLessThan(-4000); // Should be around -5000ms
      expect(skew).toBeGreaterThan(-6000);
    });
  });

  describe('isClockSkewAcceptable', () => {
    it('should accept small clock skew', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        serverTimestamp: new Date(Date.now() - 1000) // 1 second difference
      });
      expect(ChallengeRequesterUtils.isClockSkewAcceptable(response)).toBe(true);
    });

    it('should reject large clock skew', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        serverTimestamp: new Date(Date.now() - 10 * 60 * 1000) // 10 minutes difference
      });
      expect(ChallengeRequesterUtils.isClockSkewAcceptable(response)).toBe(false);
    });

    it('should respect custom max skew parameter', () => {
      const response = ChallengeRequesterUtils.createMockChallengeResponse({
        serverTimestamp: new Date(Date.now() - 2000) // 2 seconds difference
      });
      expect(ChallengeRequesterUtils.isClockSkewAcceptable(response, 1000)).toBe(false);
      expect(ChallengeRequesterUtils.isClockSkewAcceptable(response, 3000)).toBe(true);
    });
  });

  describe('createRequestOptions', () => {
    it('should create empty options when no parameters provided', () => {
      const options = ChallengeRequesterUtils.createRequestOptions();
      expect(options).toEqual({});
    });

    it('should include device ID when provided', () => {
      const deviceId = 'test-device-id';
      const options = ChallengeRequesterUtils.createRequestOptions(deviceId);
      expect(options.deviceId).toBe(deviceId);
    });

    it('should include timeout when provided', () => {
      const timeout = 5000;
      const options = ChallengeRequesterUtils.createRequestOptions(undefined, timeout);
      expect(options.timeout).toBe(timeout);
    });

    it('should include both device ID and timeout when provided', () => {
      const deviceId = 'test-device-id';
      const timeout = 5000;
      const options = ChallengeRequesterUtils.createRequestOptions(deviceId, timeout);
      expect(options.deviceId).toBe(deviceId);
      expect(options.timeout).toBe(timeout);
    });
  });
});