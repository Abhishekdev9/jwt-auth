# Deploy to Vercel Only (Free Tier)

## ⚠️ Critical Issue

Your backend uses **in-memory storage** which is incompatible with Vercel's serverless architecture.

## The Only Way to Deploy Everything to Vercel Free

You must use an **external free database** for storage.

---

## Solution: Vercel + Upstash Redis (100% Free)

### Step 1: Create Upstash Redis Database (2 minutes)

1. Go to https://upstash.com
2. Sign up (free, no credit card)
3. Create new database
4. Copy these values:
   - `UPSTASH_REDIS_REST_URL`
   - `UPSTASH_REDIS_REST_TOKEN`

**Free Tier Limits:**
- 10,000 commands per day
- 256 MB storage
- Enough for testing/small apps

### Step 2: Install Upstash SDK

```bash
cd backend
npm install @upstash/redis
```

### Step 3: Create Redis Storage Adapter

Create `backend/src/storage/RedisStorage.ts`:

```typescript
import { Redis } from '@upstash/redis';

const redis = new Redis({
  url: process.env.UPSTASH_REDIS_REST_URL!,
  token: process.env.UPSTASH_REDIS_REST_TOKEN!,
});

export class RedisStorageManager {
  // Store challenge
  async storeChallenge(challengeId: string, data: any, ttl: number = 30) {
    await redis.set(`challenge:${challengeId}`, JSON.stringify(data), {
      ex: ttl,
    });
  }

  // Get challenge
  async getChallenge(challengeId: string) {
    const data = await redis.get(`challenge:${challengeId}`);
    return data ? JSON.parse(data as string) : null;
  }

  // Store nonce
  async storeNonce(nonce: string, ttl: number = 30) {
    await redis.set(`nonce:${nonce}`, '1', { ex: ttl });
  }

  // Check nonce exists
  async nonceExists(nonce: string): Promise<boolean> {
    const exists = await redis.exists(`nonce:${nonce}`);
    return exists === 1;
  }

  // Store device
  async storeDevice(deviceId: string, data: any) {
    await redis.set(`device:${deviceId}`, JSON.stringify(data));
  }

  // Get device
  async getDevice(deviceId: string) {
    const data = await redis.get(`device:${deviceId}`);
    return data ? JSON.parse(data as string) : null;
  }
}
```

### Step 4: Update Backend to Use Redis

Replace in-memory storage with Redis in `backend/src/server.ts`:

```typescript
import { RedisStorageManager } from './storage/RedisStorage.js';

// Replace this:
// const storage = new StorageManager({ ... });

// With this:
const storage = new RedisStorageManager();
```

### Step 5: Convert Express to Serverless Functions

Create `api/` folder in root and convert routes:

**api/auth/challenge.ts:**
```typescript
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { RedisStorageManager } from '../../backend/src/storage/RedisStorage';

const storage = new RedisStorageManager();

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const { deviceId } = req.body || {};
    const challengeId = Math.random().toString(36).substring(7);
    const challenge = {
      challengeId,
      deviceId,
      createdAt: Date.now(),
      expiresAt: Date.now() + 30000,
    };

    await storage.storeChallenge(challengeId, challenge, 30);

    return res.status(200).json({
      success: true,
      data: challenge,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    return res.status(500).json({
      error: 'Failed to generate challenge',
      timestamp: new Date().toISOString(),
    });
  }
}
```

### Step 6: Update vercel.json

```json
{
  "version": 2,
  "builds": [
    {
      "src": "frontend/package.json",
      "use": "@vercel/static-build",
      "config": {
        "distDir": "dist"
      }
    },
    {
      "src": "api/**/*.ts",
      "use": "@vercel/node"
    }
  ],
  "routes": [
    {
      "src": "/api/(.*)",
      "dest": "/api/$1"
    },
    {
      "src": "/(.*)",
      "dest": "/frontend/dist/$1"
    }
  ]
}
```

### Step 7: Deploy to Vercel

```bash
# Install Vercel CLI
npm install -g vercel

# Deploy
vercel

# Add environment variables in Vercel dashboard:
# - UPSTASH_REDIS_REST_URL
# - UPSTASH_REDIS_REST_TOKEN
# - JWT_SECRET
# - FRONTEND_URL

# Deploy to production
vercel --prod
```

---

## Estimated Time

- **If you're comfortable with TypeScript**: 2-3 hours
- **If you're new to serverless**: 4-6 hours

---

## Easier Alternative: Don't Use Vercel for Backend

Instead of spending hours rewriting your backend:

### Option A: Vercel (Frontend) + Railway (Backend)
- ✅ Zero code changes
- ✅ 5 minutes to deploy
- ✅ Free for 1 month
- ⚠️ $5-10/month after

### Option B: Vercel (Frontend) + Render (Backend)
- ✅ Zero code changes
- ✅ 5 minutes to deploy
- ✅ Free forever
- ⚠️ Backend sleeps after 15 min inactivity (free tier)

### Option C: Deploy Everything to Render
- ✅ Zero code changes
- ✅ 10 minutes to deploy
- ✅ Free forever
- ⚠️ Not Vercel

---

## My Honest Recommendation

**Don't deploy backend to Vercel free tier.**

Here's why:
1. Requires 3-6 hours of code changes
2. Adds complexity (serverless + external DB)
3. Free alternatives exist (Railway, Render)
4. Your current code works perfectly on traditional hosting

**Better approach:**
- Frontend → Vercel (free forever)
- Backend → Render (free forever)
- Total time: 5 minutes
- Total cost: $0
- Code changes: 0

---

## If You Still Want Vercel-Only

Follow these steps:
1. ✅ Create Upstash Redis account
2. ✅ Install `@upstash/redis`
3. ✅ Create Redis storage adapter
4. ✅ Update all storage calls
5. ✅ Convert Express routes to serverless functions
6. ✅ Test locally with `vercel dev`
7. ✅ Deploy to Vercel
8. ✅ Add environment variables
9. ✅ Test in production

**Need help with this?** Let me know and I can generate all the code for you.

---

## Quick Decision Matrix

| Solution | Time | Cost | Code Changes | Complexity |
|----------|------|------|--------------|------------|
| Vercel + Railway | 5 min | $0 (1 mo) | None | Low |
| Vercel + Render | 5 min | $0 | None | Low |
| Vercel + Upstash | 3-6 hrs | $0 | Major | High |
| Render (both) | 10 min | $0 | None | Low |

**Winner**: Vercel (frontend) + Render (backend) = Free forever, no code changes, 5 minutes.

---

## Want Me to Generate the Code?

If you want to proceed with Vercel-only deployment, I can:
1. Create Redis storage adapter
2. Convert all routes to serverless functions
3. Update configuration files
4. Provide testing instructions

Just say "Generate Vercel serverless code" and I'll do it! 🚀
