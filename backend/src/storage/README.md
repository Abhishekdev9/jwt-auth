# In-Memory Storage Systems

This module implements comprehensive in-memory storage systems for the JWT authentication system with device keypair security. The storage systems provide TTL-based cleanup mechanisms and CRUD operations for managing device keys, challenges, and nonces.

## Architecture

The storage system consists of four main components:

### 1. DeviceKeyStorage
Manages device public keys and registration information.

**Features:**
- Store and retrieve device registrations
- User-device mapping for multi-device support
- Key rotation with history tracking
- Device activation/deactivation
- CRUD operations with proper cleanup

**Key Methods:**
- `store(registration)` - Store device registration
- `get(deviceId)` - Retrieve device by ID
- `getByUserId(userId)` - Get all devices for a user
- `rotateKey(deviceId, newKey, reason)` - Rotate device key
- `deactivate(deviceId)` - Deactivate device
- `exists(deviceId)` - Check if device exists and is active

### 2. ChallengeStorage
Manages challenge tokens with automatic TTL cleanup.

**Features:**
- 30-second TTL for challenge tokens
- Single-use enforcement
- Automatic cleanup of expired challenges
- Device-based challenge queries
- Background cleanup timer

**Key Methods:**
- `create(token, nonce, deviceId, ipAddress, ttl)` - Create challenge
- `get(token)` - Retrieve challenge (auto-removes expired)
- `validate(token)` - Check if challenge is valid
- `markUsed(token)` - Mark challenge as used
- `cleanup()` - Manual cleanup of expired challenges

### 3. NonceStorage
Prevents replay attacks through nonce uniqueness tracking.

**Features:**
- 30-second TTL for nonce tracking
- Replay attack prevention
- Cryptographically secure nonce generation
- Automatic cleanup of expired nonces
- Background cleanup timer

**Key Methods:**
- `isUnique(nonce)` - Check if nonce is unique
- `markUsed(nonce, deviceId, ttl)` - Mark nonce as used
- `validateAndMark(nonce, deviceId, ttl)` - Atomic validate and mark
- `generateNonce()` - Generate secure nonce (static method)
- `cleanup()` - Manual cleanup of expired nonces

### 4. StorageManager
Central coordinator for all storage systems.

**Features:**
- Unified interface to all storage systems
- Comprehensive health checking
- Coordinated cleanup operations
- Statistics aggregation
- Graceful shutdown handling

**Key Methods:**
- `getStats()` - Get statistics from all systems
- `cleanup()` - Cleanup all TTL-based systems
- `healthCheck()` - Comprehensive health check
- `clearAll()` - Clear all storage (testing)
- `destroy()` - Graceful shutdown

## TTL and Cleanup

### Automatic Cleanup
- Challenge and nonce storage systems run background cleanup timers
- Default cleanup interval: 10 seconds
- Configurable batch size for cleanup operations
- Timers use `unref()` to not keep process alive

### Manual Cleanup
- Exposed via HTTP endpoints for administrative use
- Can be triggered programmatically
- Returns count of cleaned up items
- Safe to call frequently

### TTL Configuration
```typescript
const storage = new StorageManager({
  challenge: { 
    intervalMs: 10000,  // 10 second cleanup interval
    batchSize: 100      // Process 100 items per cleanup
  },
  nonce: { 
    intervalMs: 10000,  // 10 second cleanup interval
    batchSize: 100      // Process 100 items per cleanup
  }
});
```

## HTTP Endpoints

The storage systems are exposed via HTTP endpoints:

### GET /api/storage/health
Returns comprehensive health status of all storage systems.

```json
{
  "healthy": true,
  "systems": {
    "devices": true,
    "challenges": true,
    "nonces": true
  },
  "stats": { ... }
}
```

### GET /api/storage/stats
Returns detailed statistics from all storage systems.

```json
{
  "devices": {
    "totalItems": 5,
    "expiredItems": 0,
    "activeItems": 4,
    "lastCleanup": "2024-01-27T13:34:20.354Z"
  },
  "challenges": { ... },
  "nonces": { ... },
  "timestamp": "2024-01-27T13:34:20.356Z"
}
```

### POST /api/storage/cleanup
Triggers manual cleanup of expired items.

```json
{
  "message": "Cleanup completed",
  "removed": {
    "challenges": 12,
    "nonces": 8
  },
  "timestamp": "2024-01-27T13:34:33.449Z"
}
```

## Security Considerations

### Data Isolation
- Each storage system maintains its own data structures
- No cross-contamination between storage types
- Proper cleanup prevents memory leaks

### TTL Security
- Challenges expire after exactly 30 seconds
- Nonces expire after exactly 30 seconds
- Server time is authoritative for all TTL calculations
- Expired items are immediately removed on access

### Memory Management
- Automatic cleanup prevents unbounded memory growth
- Background timers use `unref()` for proper shutdown
- Graceful shutdown stops all cleanup timers
- Clear separation between active and expired items

## Testing

The storage systems include comprehensive test coverage:

### Unit Tests
- **DeviceKeyStorage.test.ts** - 12 tests covering CRUD, user mapping, key rotation
- **ChallengeStorage.test.ts** - 18 tests covering creation, validation, TTL, cleanup
- **NonceStorage.test.ts** - 16 tests covering uniqueness, TTL, device queries, generation
- **StorageManager.test.ts** - 9 tests covering coordination, health checks, integration

### Integration Tests
- **storage-integration.test.ts** - 6 tests covering cross-storage operations, HTTP endpoints, error handling

### Test Coverage
- All public methods tested
- Edge cases and error conditions covered
- TTL behavior thoroughly tested
- Integration between storage systems verified
- HTTP endpoint functionality validated

## Performance Characteristics

### Memory Usage
- O(n) memory usage where n is number of stored items
- Automatic cleanup prevents unbounded growth
- Map-based storage for O(1) lookups
- Efficient batch cleanup operations

### Time Complexity
- O(1) for get/set operations
- O(k) for cleanup operations where k is batch size
- O(n) for user-based queries where n is devices per user
- O(m) for device-based queries where m is items per device

### Scalability
- Suitable for moderate loads (thousands of concurrent users)
- Configurable cleanup intervals and batch sizes
- Background cleanup doesn't block main operations
- Can be extended to use external storage for higher scale

## Requirements Satisfied

This implementation satisfies the following requirements:

- **Requirement 2.2**: Challenge tokens with 30-second TTL
- **Requirement 2.3**: Challenge expiration and rejection
- **Requirement 4.5**: Nonce cache with TTL management
- **Requirement 10.4**: Secure storage of device public keys

The storage systems provide the foundation for the JWT authentication system's security features, ensuring proper isolation, TTL management, and cleanup of sensitive authentication data.