#!/bin/bash

echo "🔍 JWT Auth System - Deployment Readiness Check"
echo "================================================"
echo ""

# Check if git is initialized
if [ -d .git ]; then
    echo "✅ Git repository initialized"
else
    echo "❌ Git repository not found. Run: git init"
    exit 1
fi

# Check if there are uncommitted changes
if [[ -n $(git status -s) ]]; then
    echo "⚠️  You have uncommitted changes. Commit them before deploying."
    echo "   Run: git add . && git commit -m 'Ready for deployment'"
else
    echo "✅ No uncommitted changes"
fi

# Check if frontend builds
echo ""
echo "🔨 Testing frontend build..."
cd frontend
if npm run build > /dev/null 2>&1; then
    echo "✅ Frontend builds successfully"
else
    echo "❌ Frontend build failed. Check errors with: cd frontend && npm run build"
    cd ..
    exit 1
fi
cd ..

# Check if backend builds
echo ""
echo "🔨 Testing backend build..."
cd backend
if npm run build > /dev/null 2>&1; then
    echo "✅ Backend builds successfully"
else
    echo "❌ Backend build failed. Check errors with: cd backend && npm run build"
    cd ..
    exit 1
fi
cd ..

# Check for required files
echo ""
echo "📄 Checking deployment files..."
if [ -f "vercel.json" ]; then
    echo "✅ vercel.json found"
else
    echo "⚠️  vercel.json not found (optional)"
fi

if [ -f ".vercelignore" ]; then
    echo "✅ .vercelignore found"
else
    echo "⚠️  .vercelignore not found (optional)"
fi

# Check environment files
echo ""
echo "🔐 Checking environment files..."
if [ -f "backend/.env.example" ]; then
    echo "✅ backend/.env.example found"
else
    echo "⚠️  backend/.env.example not found"
fi

if [ -f "frontend/.env.example" ]; then
    echo "✅ frontend/.env.example found"
else
    echo "⚠️  frontend/.env.example not found"
fi

# Summary
echo ""
echo "================================================"
echo "📋 Deployment Summary"
echo "================================================"
echo ""
echo "Your app is ready to deploy! Here's what to do:"
echo ""
echo "1. Deploy Backend to Railway:"
echo "   → Go to https://railway.app"
echo "   → New Project → Deploy from GitHub"
echo "   → Select your repository"
echo "   → Add environment variables from backend/.env.example"
echo "   → Copy your Railway URL"
echo ""
echo "2. Deploy Frontend to Vercel:"
echo "   → Go to https://vercel.com"
echo "   → Import GitHub repository"
echo "   → Root directory: frontend"
echo "   → Framework: Vite"
echo "   → Add env var: VITE_API_BASE_URL=<your-railway-url>/api"
echo "   → Deploy"
echo ""
echo "3. Update Backend CORS:"
echo "   → Railway → Variables → FRONTEND_URL=<your-vercel-url>"
echo "   → Redeploy"
echo ""
echo "📚 For detailed instructions, see:"
echo "   - QUICK_START.md (fastest path)"
echo "   - DEPLOYMENT_CHECKLIST.md (step-by-step)"
echo "   - README_DEPLOYMENT.md (overview)"
echo ""
echo "Good luck! 🚀"
