# Peblo Sync: scan → fix → rescan

I scanned my Peblo Sync Express backend (`node server.js` on `http://localhost:3000/`) with VulnScan, hardened it, and scanned it again.

| | Grade | Score | Findings (non-Info) | CORS from a random site | 35 rapid POSTs to `/api/auto-tag` |
|---|---|---|---|---|---|
| **Before** | B | 83 | 1 Medium, 3 Low | `Access-Control-Allow-Origin: *` | all 35 accepted |
| **After** | A | 100 | none | no CORS header (blocked) | 30 accepted, then `429 Too Many Requests` |

Full reports: [peblo-sync-before.json](sample-reports/peblo-sync-before.json) · [peblo-sync-after.json](sample-reports/peblo-sync-after.json)

**Before:**
- Medium: Page can be framed (clickjacking)
- Low: No Referrer-Policy
- Low: X-Powered-By reveals the framework (`Express`)
- Low: CORS allows every website (`*`)

> Express 5's default 404 handler already sends `Content-Security-Policy: default-src 'none'` and `nosniff`. That is why those two did not show up on `/`. Real JSON routes do not get them, so the fix matters even though the scan did not flag them.

## The fix (`backend/server.js`)

```bash
cd backend
npm install helmet express-rate-limit
```

```diff
 import express from 'express';
 import cors from 'cors';
+import helmet from 'helmet';
+import rateLimit from 'express-rate-limit';
 ...
 const app = express();
-app.use(cors());
-app.use(express.json({ limit: '50mb' }));
-app.use(express.urlencoded({ limit: '50mb', extended: true }));
+
+// Security headers: CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, and removes X-Powered-By.
+app.use(helmet());
+
+// Only our own frontend may call the API from a browser (was: any origin).
+const allowedOrigins = (process.env.FRONTEND_ORIGINS || 'http://localhost:5173').split(',');
+app.use(cors({ origin: allowedOrigins }));
+
+// Every /api route calls a paid AI API, so cap it: 30 requests per minute per IP.
+app.use('/api', rateLimit({
+  windowMs: 60 * 1000,
+  limit: 30,
+  standardHeaders: 'draft-7',
+  legacyHeaders: false,
+  message: { error: 'Too many requests, slow down.' },
+}));
+
+// Big bodies only where needed (audio upload); 1 MB everywhere else.
+app.use('/api/transcribe', express.json({ limit: '25mb' }));
+app.use(express.json({ limit: '1mb' }));
+app.use(express.urlencoded({ limit: '1mb', extended: true }));
```

On the deployed backend, set `FRONTEND_ORIGINS=https://<your-peblo>.vercel.app`. If it runs behind a proxy (Render, Railway, Vercel), also add `app.set('trust proxy', 1)` so the rate limiter sees the real client IP instead of the proxy's.

### Why each change matters
- **helmet()** adds about 10 security headers in one line. It closes the clickjacking, Referrer, and `X-Powered-By` findings.
- **Restricted CORS**: with `*`, any website could make its visitors' browsers call the Peblo AI endpoints, which burns the Groq quota.
- **Rate limiting**: every `/api/*` call costs real money (Groq, Tavily). One script could drain the quota or run up a bill.
- **Smaller body limit**: a 50 MB JSON limit on every route makes it cheap to tie up the server's memory. Only `/api/transcribe` needs large bodies.

## Frontend on Vercel
The React frontend is served by Vercel, so its headers go in `frontend/vercel.json`:

```json
{
  "rewrites": [{ "source": "/(.*)", "destination": "/index.html" }],
  "headers": [{
    "source": "/(.*)",
    "headers": [
      { "key": "X-Frame-Options", "value": "DENY" },
      { "key": "X-Content-Type-Options", "value": "nosniff" },
      { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
      { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains" }
    ]
  }]
}
```

Add a CSP only after testing. Supabase and Groq calls need `connect-src https://*.supabase.co <your-backend>`.
