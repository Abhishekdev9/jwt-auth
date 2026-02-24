/// <reference types="vite/client" />

// Extend the global Window interface to include crypto
declare global {
  interface Window {
    crypto: Crypto;
  }
}

// Web Crypto API types
interface CryptoKeyPair {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

interface CryptoKey {
  readonly algorithm: KeyAlgorithm;
  readonly extractable: boolean;
  readonly type: KeyType;
  readonly usages: KeyUsage[];
}

export {};