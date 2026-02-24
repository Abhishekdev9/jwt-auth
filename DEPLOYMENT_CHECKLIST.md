# Vercel Free Tier Deployment Checklist

## ⚠️ CRITICAL: Your Backend Won't Work As-Is on Vercel

Your backend uses **in-memory storage** which is incompatible with Vercel's serverless architecture. You have 2 options:

---

## Option 1: Frontend Only on Vercel (Recommended for Free)

Deploy only the frontend to Vercel and use a free backend hosting service.

### ✅ Step-by-Step:

#### A. Deploy Backend to Railway (Free)

1. **Sign up for Railway**
   - Go to https://railway.app
   - Sign up with GitHub
   - Get $5 free credit (enough for ~1 month)

2. **Deploy Backend**
   ```bash
   # Push your code to GitHub first
   git add .
   git commit -m "Prepare for deployment"
   git push origin main
   ```
   
   - Click "New Project" in Railway
   - Select "Deploy from GitHub repo"
   - Choose your repository
   - Select "backend" as root directory
   - Railway will auto-detect and deploy

3. **Configure Environment Variables in Railway**
   - Go to your project → Variables
   - Add these:
   ```
   PORT=3003
   NODE_ENV=production
   JWT_SECRET=your-super-secret-key-at-least-32-characters-long
   JWT_EXPIRES_IN=24h
   FRONTEND_URL=https://your-app.vercel.app
   ```

4. **Get Your Backend URL**
   - Railway will give you a URL like: `https://your-backend.railway.app`
   - Copy this URL

#### B. Deploy Frontend to Vercel

1. **Update Frontend Environment**
   
   Create `frontend/.env.production`:
   ```env
   VITE_API_BASE_URL=https://your-backend.railway.app/api
   ```

2. **Deploy to Vercel**
   - Go to https://vercel.com
   - Click "Add New Project"
   - Import your GitHub repository
   - Configure:
     - **Root Directory**: `frontend`
     - **Framework Preset**: Vite
     - **Build Command**: `npm run build`
     - **Output Directory**: `dist`
   - Add Environment Variable:
     - `VITE_API_BASE_URL` = `https://your-backend.railway.app/api`
   - Click "Deploy"

3. **Update Backend CORS**
   - Go back to Railway
   - Update `FRONTEND_URL` to your Vercel URL
   - Redeploy backend

4. **Test**
   - Visit your Vercel URL
   - Try registering and authenticating

---

## Option 2: Migrate to Vercel KV (More Work, Fully Free)

Convert your backend to use Vercel KV (Redis) for storage.

### ⚠️ This Requires Code Changes

You'll need to:
1. Install `@vercel/kv`
2. Rewrite storage layer to use Redis
3. Convert Express app to serverless functions
4. Test thoroughly

**Estimated Time**: 2-4 hours of development

---

## Option 3: Use Free External Database

Keep backend on Vercel but use external free storage:

### Free Storage Options:
- **Upstash Redis**: 10,000 commands/day free
- **MongoDB Atlas**: 512 MB free
- **Supabase**: PostgreSQL free tier

**Estimated Time**: 1-2 hours of development

---

## Recommended: Option 1 (Frontend on Vercel + Backend on Railway)

This is the fastest path with zero code changes needed.

### Quick Commands:

```bash
# 1. Ensure everything is committed
git add .
git commit -m "Ready for deployment"
git push origin main

# 2. Test builds locally
cd frontend && npm run build
cd ../backend && npm run build

# 3. Deploy backend to Railway (via web UI)
# 4. Deploy frontend to Vercel (via web UI)
```

---

## After Deployment

### Test Your Deployment:

1. **Health Check**
   ```bash
   # Backend
   curl https://your-backend.railway.app/health
   
   # Frontend
   curl https://your-app.vercel.app
   ```

2. **Test Authentication Flow**
   - Open your Vercel URL in browser
   - Open DevTools Console
   - Click "Register with Full Security"
   - Click "Test Protected API"
   - Should see success messages

3. **Check Logs**
   - Railway: Project → Deployments → Logs
   - Vercel: Project → Deployments → Function Logs

---

## Troubleshooting

### CORS Errors
- Verify `FRONTEND_URL` in Railway matches your Vercel URL exactly
- Include `https://` in the URL
- Redeploy backend after changing

### Build Fails on Vercel
- Check Node version compatibility
- Verify `package.json` has all dependencies
- Check build logs for specific errors

### Backend Not Responding
- Check Railway logs for errors
- Verify environment variables are set
- Ensure backend is running (check Railway dashboard)

### Authentication Fails
- Verify `JWT_SECRET` is set in Railway
- Check that `VITE_API_BASE_URL` in Vercel points to Railway
- Open browser DevTools → Network tab to see API calls

---

## Cost Summary (Free Tier)

### Railway:
- ✅ $5 free credit/month
- ✅ Enough for small apps
- ✅ Persistent storage works
- ✅ No cold starts

### Vercel:
- ✅ 100 GB bandwidth/month
- ✅ Unlimited deployments
- ✅ Automatic HTTPS
- ✅ Global CDN

**Total Cost**: $0/month (until Railway credit runs out)

---

## When Railway Credit Runs Out

After ~1 month, you'll need to either:
1. Add payment method to Railway ($5-10/month)
2. Switch to Render.com (free tier available)
3. Switch to Fly.io (free tier available)
4. Migrate backend to Vercel with KV storage

---

## Need Help?

Common issues and solutions:

**Q: Can I deploy everything to Vercel for free?**
A: Not with your current architecture. You need persistent storage which Vercel doesn't provide for free.

**Q: How long does Railway free credit last?**
A: About 1 month for a small app like this.

**Q: Can I use Vercel KV for free?**
A: Vercel KV requires a paid plan ($20/month).

**Q: What's the easiest option?**
A: Frontend on Vercel + Backend on Railway (Option 1).

---

## Ready to Deploy?

1. ✅ Code is committed to GitHub
2. ✅ Railway account created
3. ✅ Vercel account created
4. ✅ Environment variables prepared
5. ✅ Backend deployed to Railway
6. ✅ Frontend deployed to Vercel
7. ✅ CORS configured
8. ✅ Tested in browser

Good luck! 🚀
