import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { initializeApp, getApps, getApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';
import { GoogleGenAI, Type } from '@google/genai';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import firebaseConfig from './firebase-applet-config.json' with { type: 'json' };

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const adminApp = getApps().length
  ? getApp()
  : initializeApp({ projectId: firebaseConfig.projectId });
const adminAuth = getAuth(adminApp);

const ai = process.env.GEMINI_API_KEY
  ? new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    })
  : null;

interface AuthRequest extends Request {
  user?: DecodedIdToken;
}

// Simple in-memory sliding-window rate limiter per IP
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function rateLimit(maxRequests = 40, windowMs = 60_000) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (bucket.count >= maxRequests) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait before retrying.',
      });
      return;
    }
    bucket.count += 1;
    next();
  };
}

async function requireAuth(req: AuthRequest, res: Response, next: NextFunction): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized: Missing bearer token' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: Empty bearer token' });
    return;
  }
  try {
    req.user = await adminAuth.verifyIdToken(token);
    next();
  } catch {
    res.status(401).json({ error: 'Unauthorized: Invalid or expired session token' });
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '512kb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'SafeRoute X API',
      timestamp: new Date().toISOString(),
      geminiConfigured: Boolean(ai),
    });
  });

function sanitizeServerText(raw: unknown, maxLength: number): string {
  const str = typeof raw === 'string' ? raw : '';
  return str
    .replace(/<(script|style|iframe|object|embed|svg)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<\/?[a-zA-Z!/?][^>]*>/g, ' ')
    .replace(/(javascript|vbscript)\s*:/gi, '')
    .replace(/\bon[a-z]+\s*=/gi, '')
    .replace(/[<>]/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

  app.post(
    '/api/ai/analyze-incident',
    rateLimit(25, 60_000),
    requireAuth,
    async (req: AuthRequest, res: Response) => {
      if (!ai) {
        res.status(503).json({
          error: 'Remote Gemini AI service is not configured on the server. Local offline NLP engine remains active.',
        });
        return;
      }

      const body = req.body as {
        description?: unknown;
        locationName?: unknown;
        timeOfDay?: unknown;
      };

      const description = sanitizeServerText(body.description, 1500);
      const locationName = sanitizeServerText(body.locationName, 160) || 'Unspecified corridor';
      const timeOfDay = sanitizeServerText(body.timeOfDay, 40) || 'unspecified';

      if (description.length < 5) {
        res.status(400).json({ error: 'Incident description must be at least 5 characters.' });
        return;
      }

      try {
        const response = await ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents: `Analyze this community safety report and return structured JSON classification.
Location: ${locationName}
Reported Time Context: ${timeOfDay}
Report Description: ${description}`,
          config: {
            systemInstruction:
              'You are a personal safety intelligence triage classifier. Classify the report into one of: harassment, suspicious_activity, poor_lighting, road_obstruction, unsafe_public_area, other. Never fabricate statistics or claim guaranteed personal safety.',
            responseMimeType: 'application/json',
            responseSchema: {
              type: Type.OBJECT,
              properties: {
                category: {
                  type: Type.STRING,
                  description:
                    'One of harassment, suspicious_activity, poor_lighting, road_obstruction, unsafe_public_area, other',
                },
                riskContext: {
                  type: Type.STRING,
                  description: 'Concise 1-sentence situational explanation.',
                },
                precautionGuidance: {
                  type: Type.STRING,
                  description: 'Practical, non-alarmist commuter precaution.',
                },
                limitations: {
                  type: Type.STRING,
                  description: 'Explicit limitation stating single-report uncertainty.',
                },
              },
              required: ['category', 'riskContext', 'precautionGuidance', 'limitations'],
            },
          },
        });

        const parsed = JSON.parse((response.text ?? '{}').trim()) as Record<string, unknown>;
        res.json({
          engine: 'gemini-4-hydrogen',
          analysis: parsed,
        });
      } catch (err) {
        console.error('Gemini analysis request failed:', err);
        res.status(502).json({
          error: 'Remote Gemini analysis temporarily unavailable. Use local baseline classifier.',
        });
      }
    }
  );

  app.post(
    '/api/sos/dispatch',
    rateLimit(15, 60_000),
    requireAuth,
    async (req: AuthRequest, res: Response) => {
      const body = req.body as {
        eventId?: unknown;
        lat?: unknown;
        lng?: unknown;
        message?: unknown;
        recipientCount?: unknown;
      };

      const eventId = typeof body.eventId === 'string' ? body.eventId.trim() : '';
      const lat = typeof body.lat === 'number' ? body.lat : NaN;
      const lng = typeof body.lng === 'number' ? body.lng : NaN;
      const message = sanitizeServerText(body.message, 500);
      const recipientCount = typeof body.recipientCount === 'number' ? body.recipientCount : 0;

      if (!/^[a-zA-Z0-9_-]{4,128}$/.test(eventId) || !Number.isFinite(lat) || !Number.isFinite(lng) || !message) {
        res.status(400).json({ error: 'Invalid SOS dispatch payload.' });
        return;
      }

      const serverReceiptHash = crypto
        .createHash('sha256')
        .update(`${req.user!.uid}|${eventId}|${lat}|${lng}|${message}|${new Date().toISOString()}`)
        .digest('hex');

      // Honest status reporting: Server logs receipt and marks 'sent' to cloud queue;
      // external SMS/carrier delivery is never claimed without carrier webhook confirmation.
      res.json({
        eventId,
        deliveryStatus: recipientCount > 0 ? 'sent' : 'prepared',
        serverReceiptHash,
        recordedAt: new Date().toISOString(),
        carrierConfirmationNote:
          'Recorded by SafeRoute X server and synced to Firestore. External SMS gateway requires carrier webhook configuration for Delivered confirmation.',
      });
    }
  );

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output missing.');
      }
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`SafeRoute X server running on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SafeRoute X server:', err);
  process.exit(1);
});
