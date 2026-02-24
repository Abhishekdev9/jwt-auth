# 🚀 Quick Start: Deploy to Vercel Free Tier

## The Reality Check

Your app has a **React frontend** + **Express backend** with in-memory storage.

**Vercel Free Tier Limitation**: No persistent storage for serverless functions.

**Your Options**:
1. ✅ **Frontend on Vercel + Backend elsewhere** (Recommended)
2. ⚠️ **Rewrite backend for Vercel** (Requires code changes)

---

## Fastest Solution: Split Deployment

### Step 1: Deploy Backend to Railway (2 minutes)

1. Go to https://railway.app
2. Sign up with GitHub (get $5 free credit)
3. Click "New Project" → "Deploy from GitHub repo"
4. Select your repository
5. Click "Add variables" and add:
   ```
   PORT=3003
   JWT_SECRET=change-this-to-a-very-long-random-string-at-least-32-chars
   FRONTEND_URL=https://your-app.vercel.app
   ```
6. Railway will auto-deploy
7. Copy your Railway URL (e.g., `https://jwt-auth-backend-production.up.railway.app`)

### Step 2: Deploy Frontend to Vercel (2 minutes)

1. Go to https://vercel.com
2. Click "Add New Project" → Import your GitHub repo
3. Configure:
   - **Root Directory**: `frontend`
   - **Framework**: Vite
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
4. Add Environment Variable:
   - Name: `VITE_API_BASE_URL`
   - Value: `https://your-railway-url.railway.app/api`
5. Click "Deploy"
6. Copy your Vercel URL

### Step 3: Update Backend CORS (1 minute)

1. Go back to Railway
2. Update `FRONTEND_URL` variable to your Vercel URL
3. Redeploy (Railway will auto-redeploy)

### Step 4: Test (1 minute)

1. Open your Vercel URL in browser
2. Click "Register with Full Security"
3. Click "Test Protected API"
4. ✅ Success!

---

## Alternative: Frontend-Only Demo on Vercel

If you just want to deploy the frontend for demo purposes:

### Quick Deploy:

```bash
# 1. Rename the config file
mv vercel-frontend-only.json vercel.json

# 2. Push to GitHub
git add .
git commit -m "Deploy frontend to Vercel"
git push origin main

# 3. Deploy to Vercel
# - Import from GitHub
# - Root: frontend
# - Framework: Vite
# - Deploy
```

**Note**: Backend API calls will fail unless you point to a deployed backend.

---

## Environment Variables You Need

### For Railway (Backend):
```env
PORT=3003
NODE_ENV=production
JWT_SECRET=your-super-secret-key-minimum-32-characters-long
JWT_EXPIRES_IN=24h
FRONTEND_URL=https://your-app.vercel.app
CHALLENGE_TTL_SECONDS=30
NONCE_TTL_SECONDS=30
TIMESTAMP_TOLERANCE_SECONDS=30
```

### For Vercel (Frontend):
```env
VITE_API_BASE_URL=https://your-backend.railway.app/api
```

---

## Costs

- **Vercel**: $0/month (free tier)
- **Railway**: $0/month (free $5 credit, lasts ~1 month)
- **Total**: FREE for first month

---

## What If I Want 100% Free Forever?

You'll need to migrate your backend storage to use a free external service:

**Free Storage Options**:
- Upstash Redis (10k commands/day free)
- MongoDB Atlas (512 MB free)
- Supabase PostgreSQL (500 MB free)

Then you can deploy backend to:
- Render.com (free tier)
- Fly.io (free tier)
- Vercel (with external storage)

**Time Required**: 2-4 hours of code changes

---

## Need Help?

Check these files:
- `DEPLOYMENT_CHECKLIST.md` - Detailed step-by-step guide
- `VERCEL_DEPLOYMENT.md` - Technical details and options

Or just follow the "Fastest Solution" above! 🚀
