// Basic test to verify Jest and fast-check setup for frontend
import fc from 'fast-check';

describe('Frontend Testing Framework Setup', () => {
  test('Jest is working correctly', () => {
    expect(true).toBe(true);
  });

  test('TypeScript compilation is working', () => {
    const testObject: { message: string } = { message: 'Hello, TypeScript!' };
    expect(testObject.message).toBe('Hello, TypeScript!');
  });

  test('fast-check is configured correctly', () => {
    fc.assert(
      fc.property(fc.string(), (s: string) => {
        return typeof s === 'string';
      })
    );
  });

  test('Web Crypto API mock is available', () => {
    expect(global.crypto).toBeDefined();
    expect(global.crypto.subtle).toBeDefined();
    expect(global.crypto.getRandomValues).toBeDefined();
    expect(global.crypto.randomUUID).toBeDefined();
  });

  test('TextEncoder/TextDecoder are available', () => {
    expect(global.TextEncoder).toBeDefined();
    expect(global.TextDecoder).toBeDefined();
    
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const testString = 'Hello, World!';
    const encoded = encoder.encode(testString);
    const decoded = decoder.decode(encoded);
    
    expect(decoded).toBe(testString);
  });

  test('localStorage mock is available', () => {
    expect(window.localStorage).toBeDefined();
    expect(window.localStorage.setItem).toBeDefined();
    expect(window.localStorage.getItem).toBeDefined();
  });

  test('sessionStorage mock is available', () => {
    expect(window.sessionStorage).toBeDefined();
    expect(window.sessionStorage.setItem).toBeDefined();
    expect(window.sessionStorage.getItem).toBeDefined();
  });

  test('custom device ID matcher is working', () => {
    const validDeviceId = 'device-123456789';
    const invalidDeviceId = 'dev';
    
    expect(validDeviceId).toBeValidDeviceId();
    expect(invalidDeviceId).not.toBeValidDeviceId();
  });

  test('custom challenge matcher is working', () => {
    const validChallenge = 'challenge-abcdef123456789';
    const invalidChallenge = 'short';
    
    expect(validChallenge).toBeValidChallenge();
    expect(invalidChallenge).not.toBeValidChallenge();
  });

  test('custom nonce matcher is working', () => {
    const validNonce = 'nonce123456789';
    const invalidNonce = 'n';
    
    expect(validNonce).toBeValidNonce();
    expect(invalidNonce).not.toBeValidNonce();
  });

  test('Web Crypto API generateKey mock works', async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256',
      },
      false,
      ['sign', 'verify']
    );
    
    expect(keyPair).toBeDefined();
    expect(keyPair.publicKey).toBeDefined();
    expect(keyPair.privateKey).toBeDefined();
  });

  test('Web Crypto API sign mock works', async () => {
    const data = new TextEncoder().encode('test data');
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      {} as CryptoKey, // Mock key
      data
    );
    
    expect(signature).toBeInstanceOf(ArrayBuffer);
    expect(signature.byteLength).toBe(64); // Mock signature length
  });
});