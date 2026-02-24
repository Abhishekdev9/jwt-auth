// Vercel Serverless Function - API Status
export default function handler(req, res) {
    res.status(200).json({
        message: 'JWT Authentication System Backend',
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        platform: 'vercel-serverless'
    });
}
