# JWT Authentication System - Full Security

Production-ready JWT authentication with device keypair security, challenge-response, and replay attack prevention.

## Features

✅ ECDSA P-256 device keypair authentication  
✅ Challenge-response flow (30-second expiry)  
✅ Device + payload signatures  
✅ Nonce validation (single-use)  
✅ Timestamp validation (±30 seconds)  
✅ JWT tokens (24-hour expiry)  
✅ Replay attack prevention  

## Quick Start

### 1. Install Dependencies
```bash
npm install
```

### 2. Start Backend
```bash
cd backend
npm run dev
```
Backend runs on: `http://localhost:3003`

### 3. Start Frontend
```bash
cd frontend
npm run dev
```
Frontend runs on: `http://localhost:3000`

### 4. Test
1. Open `http://localhost:3000` in browser
2. Click "Register with Full Security"
3. Click "Test Protected API (Full Security)"
4. ✅ Success!

## Security Testing

### Test Replay Attack Prevention
1. Open DevTools (F12) → Network tab
2. Click "Test Protected API"
3. Right-click request → Copy as cURL
4. Paste in terminal and run
5. ❌ Fails with "Nonce has already been used"

### Test Postman
1. Try calling `GET http://localhost:3003/api/protected/profile` with JWT token
2. ❌ Fails with "Authentication failed" (no private key to sign)

## How It Works

### Registration
1. Browser generates ECDSA P-256 keypair
2. Public key sent to backend (PEM format)
3. Private key stays in browser
4. Backend returns JWT token + device ID

### Authentication
1. Request challenge from backend
2. Sign challenge + timestamp + nonce with private key
3. Sign payload with private key
4. Send all signatures + JWT in headers
5. Backend validates all security components
6. Returns protected data

## API Endpoints

### Public
- `POST /api/auth/challenge` - Request challenge token
- `POST /api/auth/register-device` - Register device with public key

### Protected (Full Security Required)
- `GET /api/protected/profile` - Get user profile
- `POST /api/protected/data` - Submit data
- `GET /api/protected/device-info` - Get device info
- `POST /api/protected/test-authentication` - Test auth flow

### Monitoring
- `GET /api/security/logs` - Security logs
- `GET /api/security/stats` - Security statistics
- `GET /api/system/health` - System health

## Configuration

### Backend (.env)
```env
PORT=3003
JWT_SECRET=your-secret-key
JWT_EXPIRATION=24h
FRONTEND_URL=http://localhost:3000
```

### Frontend (src/App.tsx)
```typescript
config: {
  baseUrl: 'http://localhost:3003',
  autoRefreshToken: true,
  enableLogging: true
}
```

## Project Structure

```
├── backend/
│   ├── src/
│   │   ├── middleware/      # Authentication middleware
│   │   ├── validators/      # Security validators
│   │   ├── storage/         # Data storage
│   │   ├── utils/           # JWT utilities
│   │   └── server.ts        # Express server
│   └── package.json
├── frontend/
│   ├── src/
│   │   ├── components/      # React components
│   │   ├── hooks/           # Custom hooks
│   │   ├── AuthenticationService.ts
│   │   ├── DeviceKeypairManager.ts
│   │   ├── RequestSigner.ts
│   │   ├── ChallengeRequester.ts
│   │   └── App.tsx
│   └── package.json
└── package.json
```

## Security

- Private keys never transmitted
- Challenge expires in 30 seconds
- Nonce can only be used once
- Signatures prevent tampering
- Timestamp prevents old requests
- JWT tokens expire in 24 hours

## Production Deployment

1. Change JWT secret in backend `.env`
2. Enable HTTPS
3. Configure proper CORS origins
4. Set up monitoring and alerting
5. Review rate limiting settings

## License

MIT
