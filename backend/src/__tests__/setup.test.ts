// Basic test to verify Jest and fast-check setup for backend
import fc from 'fast-check';

describe('Backend Testing Framework Setup', () => {
  test('Jest is working correctly', () => {
    expect(true).toBe(true);
  });

  test('TypeScript compilation is working', () => {
    const testObject: { message: string } = { message: 'Hello, TypeScript!' };
    expect(testObject.message).toBe('Hello, TypeScript!');
  });

  test('fast-check is configured correctly', () => {
    fc.assert(
      fc.property(fc.integer(), (n: number) => {
        return typeof n === 'number';
      })
    );
  });

  test('crypto module is available', () => {
    expect(global.crypto).toBeDefined();
    expect(global.crypto.getRandomValues).toBeDefined();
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

  test('custom JWT matcher is working', () => {
    const validJWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const invalidJWT = 'invalid-jwt-format';
    
    expect(validJWT).toBeValidJWT();
    expect(invalidJWT).not.toBeValidJWT();
  });

  test('custom timestamp matcher is working', () => {
    const now = Date.now();
    const pastTime = now - 60000; // 1 minute ago
    
    expect(now).toBeWithinTimeWindow(30);
    expect(pastTime).not.toBeWithinTimeWindow(30);
  });
});