# Vercel Free Tier Deployment Guide

## ⚠️ Important Limitations

Your current backend uses **in-memory storage** which won't work on Vercel because:
- Serverless functions are stateless
- Each request may hit a different instance
- Memory resets between invocations

## Solution Options

### Option A: Use Vercel KV (Redis) - Recommended
Vercel offers free KV storage (Redis) that works with serverless functions.

**Free Tier Limits:**
- 256 MB storage
- 100,000 commands/month
- 1 GB bandwidth/month

### Option B: Use External Free Services
- **Upstash Redis**: 10,000 commands/day free
- **MongoDB Atlas**: 512 MB free
- **Supabase**: PostgreSQL free tier

### Option C: Simplified Stateless Mode (Quick Start)
Deploy with limited functionality - no persistent storage.
Good for testing, not for production.

---

## Quick Deployment Steps

### 1. Install Vercel CLI (Optional)
```bash
npm install -g vercel
```

### 2. Prepare Environment Variables

Create `.env.production` in root:
```env
# JWT Configuration
JWT_SECRET=your-super-secret-jwt-key-minimum-32-characters-long
JWT_EXPIRES_IN=24h

# Security Configuration
CHALLENGE_TTL_SECONDS=30
NONCE_TTL_SECONDS=30
TIMESTAMP_TOLERANCE_SECONDS=30

# Frontend URL (update after first deployment)
FRONTEND_URL=https://your-app.vercel.app

# Rate Limiting
RATE_LIMIT_WINDOW_MS=900000
RATE_LIMIT_MAX_REQUESTS=100
```

### 3. Deploy via GitHub (Recommended)

1. **Push to GitHub:**
   ```bash
   git add .
   git commit -m "Prepare for Vercel deployment"
   git push origin main
   ```

2. **Connect to Vercel:**
   - Go to https://vercel.com
   - Click "Add New Project"
   - Import your GitHub repository
   - Configure settings (see below)

3. **Vercel Project Settings:**
   - **Framework Preset**: Vite
   - **Root Directory**: `./` (leave as root)
   - **Build Command**: `npm run build`
   - **Output Directory**: `frontend/dist`
   - **Install Command**: `npm install`

4. **Add Environment Variables:**
   - Go to Project Settings → Environment Variables
   - Add all variables from `.env.production`
   - Make sure to add `JWT_SECRET` with a strong value

5. **Deploy:**
   - Click "Deploy"
   - Wait for build to complete
   - Get your deployment URL

### 4. Deploy via CLI (Alternative)

```bash
# Login to Vercel
vercel login

# Deploy
vercel

# Follow prompts:
# - Link to existing project? No
# - Project name: jwt-auth-system
# - Directory: ./
# - Override settings? No

# Deploy to production
vercel --prod
```

### 5. Update Frontend URL

After first deployment:
1. Copy your Vercel URL (e.g., `https://jwt-auth-system.vercel.app`)
2. Go to Vercel Dashboard → Project Settings → Environment Variables
3. Update `FRONTEND_URL` to your actual URL
4. Redeploy

---

## Current Architecture Issues for Vercel

### ❌ Won't Work on Vercel Free Tier:
1. **In-memory storage** (StorageManager)
   - Challenges stored in memory
   - Nonces stored in memory
   - Device registrations stored in memory
   
2. **Long-running processes**
   - Cleanup intervals
   - Background jobs

3. **Stateful connections**
   - WebSocket connections
   - Server-side sessions

### ✅ Will Work:
- JWT token generation/validation
- Cryptographic operations
- Request/response handling
- CORS configuration
- Rate limiting (with external store)

---

## Recommended: Migrate to Vercel KV

### Step 1: Install Vercel KV
```bash
npm install @vercel/kv
```

### Step 2: Enable KV in Vercel Dashboard
1. Go to your project in Vercel
2. Navigate to Storage tab
3. Create KV Database
4. Copy connection string

### Step 3: Update Backend Code
Replace in-memory storage with KV storage:

```typescript
import { kv } from '@vercel/kv';

// Store challenge
await kv.set(`challenge:${challengeId}`, challengeData, { ex: 30 });

// Get challenge
const challenge = await kv.get(`challenge:${challengeId}`);

// Store nonce
await kv.set(`nonce:${nonce}`, true, { ex: 30 });

// Check nonce
const exists = await kv.exists(`nonce:${nonce}`);
```

---

## Alternative: Deploy Backend Elsewhere (Free)

If you want to keep your current backend as-is:

### Backend → Railway (Free $5 credit/month)
1. Sign up at https://railway.app
2. Connect GitHub repo
3. Select `backend` folder
4. Deploy
5. Get Railway URL

### Frontend → Vercel
1. Update `frontend/.env`:
   ```env
   VITE_API_BASE_URL=https://your-backend.railway.app/api
   ```
2. Deploy to Vercel

---

## Testing After Deployment

### 1. Check Health Endpoint
```bash
curl https://your-app.vercel.app/api/health
```

### 2. Test Frontend
Open `https://your-app.vercel.app` in browser

### 3. Check Logs
- Vercel Dashboard → Your Project → Deployments → View Function Logs

---

## Troubleshooting

### Build Fails
- Check Node version (Vercel uses Node 18 by default)
- Verify all dependencies are in `package.json`
- Check build logs in Vercel dashboard

### API Routes Don't Work
- Ensure `vercel.json` is in root directory
- Check API routes are in `/api` folder
- Verify rewrites configuration

### CORS Errors
- Update `FRONTEND_URL` environment variable
- Redeploy after changing env vars
- Check browser console for exact error

### Authentication Fails
- Verify `JWT_SECRET` is set in Vercel env vars
- Check that it's at least 32 characters
- Ensure all required env vars are set

---

## Cost Breakdown (Free Tier)

**Vercel Free Tier Includes:**
- ✅ 100 GB bandwidth/month
- ✅ Unlimited deployments
- ✅ Automatic HTTPS
- ✅ Global CDN
- ✅ Preview deployments
- ✅ Serverless functions (100 GB-hours)
- ✅ 10-second function timeout

**Limitations:**
- ⚠️ No persistent storage (need external service)
- ⚠️ Cold starts on functions
- ⚠️ 10-second max execution time
- ⚠️ 1 concurrent build

---

## Next Steps

Choose your path:

### Path 1: Quick Deploy (Limited Functionality)
1. Deploy as-is to see it work
2. Migrate to persistent storage later
3. Good for testing/demo

### Path 2: Production Ready
1. Set up Vercel KV or external Redis
2. Migrate storage layer
3. Deploy with full functionality

### Path 3: Hybrid Approach
1. Deploy frontend to Vercel
2. Deploy backend to Railway/Render
3. Keep current architecture

---

## Need Help?

Run these commands to check your setup:

```bash
# Check if ready for deployment
npm run build

# Test production build locally
cd frontend && npm run preview

# Check backend builds
cd backend && npm run build
```

Would you like me to:
1. Create the Vercel KV adapter for your storage?
2. Set up the serverless function structure?
3. Create a simplified stateless version for quick testing?
