/**
 * Type definitions for in-memory storage systems
 */

export interface DeviceRegistration {
  deviceId: string;
  publicKey: string; // PEM format
  userId?: string;
  registeredAt: Date;
  lastUsed: Date;
  isActive: boolean;
  keyRotationHistory: KeyRotationRecord[];
}

export interface KeyRotationRecord {
  oldKeyFingerprint: string;
  newKeyFingerprint: string;
  rotatedAt: Date;
  reason: string;
}

export interface StoredChallenge {
  token: string;
  nonce: string;
  deviceId?: string | undefined;
  createdAt: Date;
  expiresAt: Date;
  used: boolean;
  ipAddress?: string | undefined;
}

export interface NonceRecord {
  nonce: string;
  deviceId?: string | undefined;
  usedAt: Date;
  expiresAt: Date;
}

export interface TTLCleanupOptions {
  intervalMs?: number; // Cleanup interval in milliseconds
  batchSize?: number;  // Number of items to clean per batch
}

export interface StorageStats {
  totalItems: number;
  expiredItems: number;
  activeItems: number;
  lastCleanup: Date;
}