/**
 * ChallengeRequester - Handles challenge token requests for authentication
 * 
 * Responsibilities:
 * - Request challenge tokens from backend
 * - Validate challenge response format
 * - Handle network errors with retry logic
 */

export interface ChallengeResponse {
  challenge: string;
  nonce: string;
  expiresAt: Date;
  serverTimestamp: Date;
}

export interface ChallengeRequestOptions {
  deviceId?: string;
  timeout?: number;
  retryAttempts?: number;
}

export interface ChallengeRequester {
  requestChallenge(options?: ChallengeRequestOptions): Promise<ChallengeResponse>;
  isReady(): boolean;
}

/**
 * HTTP-based implementation of ChallengeRequester
 */
export class HttpChallengeRequester implements ChallengeRequester {
  private readonly baseUrl: string;
  private readonly defaultTimeout: number = 10000;
  private readonly defaultRetryAttempts: number = 2;
  private readonly maxClockSkew: number = 5 * 60 * 1000; // 5 minutes
  private readonly expectedTTL: number = 30 * 1000; // 30 seconds
  private readonly ttlTolerance: number = 5 * 1000; // 5 seconds

  constructor(baseUrl: string = '') {
    this.baseUrl = baseUrl.replace(/\/$/, '');
  }

  /**
   * Requests a challenge token from the backend with retry logic
   */
  async requestChallenge(options: ChallengeRequestOptions = {}): Promise<ChallengeResponse> {
    const { deviceId, timeout = this.defaultTimeout, retryAttempts = this.defaultRetryAttempts } = options;
    let lastError: Error | null = null;

    for (let attempt = 0; attempt <= retryAttempts; attempt++) {
      try {
        const response = await this.makeRequest(deviceId, timeout);
        this.validateChallengeResponse(response);
        return response;
      } catch (error) {
        lastError = error instanceof Error ? error : new Error('Unknown error occurred');

        if (this.isNonRetryableError(error) || attempt === retryAttempts) {
          throw lastError;
        }

        // Exponential backoff
        await this.delay(Math.min(1000 * Math.pow(2, attempt), 5000));
      }
    }

    throw lastError!;
  }

  /**
   * Validates the complete challenge response structure
   */
  private validateChallengeResponse(response: ChallengeResponse): void {
    if (!response || typeof response !== 'object') {
      throw new Error('Invalid challenge response structure');
    }

    const { challenge, nonce, expiresAt, serverTimestamp } = response;

    // Validate hex format (64 characters for 32 bytes)
    const hexPattern = /^[a-f0-9]{64}$/i;
    if (!hexPattern.test(challenge)) {
      throw new Error('Invalid challenge format');
    }
    if (!hexPattern.test(nonce)) {
      throw new Error('Invalid nonce format');
    }

    // Validate dates
    if (!(expiresAt instanceof Date) || !(serverTimestamp instanceof Date)) {
      throw new Error('Invalid date format in response');
    }

    // Check expiration is in the future
    if (expiresAt <= new Date()) {
      throw new Error('Challenge already expired');
    }

    // Validate clock skew
    const timeDiff = Math.abs(new Date().getTime() - serverTimestamp.getTime());
    if (timeDiff > this.maxClockSkew) {
      throw new Error('Server clock skew too large');
    }

    // Validate TTL
    const actualTTL = expiresAt.getTime() - serverTimestamp.getTime();
    if (Math.abs(actualTTL - this.expectedTTL) > this.ttlTolerance) {
      throw new Error('Invalid challenge TTL');
    }
  }

  /**
   * Checks if the requester is ready
   */
  isReady(): boolean {
    return typeof this.baseUrl === 'string';
  }

  /**
   * Makes HTTP request to challenge endpoint
   */
  private async makeRequest(deviceId?: string, timeout: number = this.defaultTimeout): Promise<ChallengeResponse> {
    const url = `${this.baseUrl}/api/auth/challenge`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeout);

    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        body: JSON.stringify(deviceId ? { deviceId } : {}),
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        const errorText = await response.text().catch(() => 'Unknown error');
        throw new Error(`HTTP ${response.status}: ${errorText}`);
      }

      const responseData = await response.json();
      const data = responseData.data || responseData;

      return {
        challenge: data.challenge,
        nonce: data.nonce,
        expiresAt: new Date(data.expiresAt),
        serverTimestamp: new Date(data.serverTimestamp)
      };
    } catch (error) {
      clearTimeout(timeoutId);

      if (error instanceof Error) {
        if (error.name === 'AbortError') {
          throw new Error(`Request timeout after ${timeout}ms`);
        }
        if (error.message.includes('Failed to fetch')) {
          throw new Error('Network error: Unable to connect to server');
        }
      }
      throw error;
    }
  }

  /**
   * Checks if error should not be retried
   */
  private isNonRetryableError(error: unknown): boolean {
    if (!(error instanceof Error)) return false;

    const message = error.message.toLowerCase();
    return message.includes('http 4') ||
      message.includes('invalid') ||
      message.includes('timeout') ||
      message.includes('unauthorized') ||
      message.includes('forbidden');
  }

  /**
   * Creates a delay promise
   */
  private delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

/**
 * Factory function to create a ChallengeRequester instance
 */
export function createChallengeRequester(baseUrl?: string): ChallengeRequester {
  return new HttpChallengeRequester(baseUrl);
}