# SafeRoute X

> **Intelligence in Every Journey. Security at Every Step.**  
> AI-Powered, Cybersecure, and Offline-First Personal Safety & Navigation Platform.

## Architecture Overview

- **Frontend & PWA**: React 19, TypeScript, Tailwind CSS v4, `vite-plugin-pwa`, Leaflet interactive map with automatic offline vector road-network rendering.
- **Backend (`server.ts`)**: Express server on port `3000` with Firebase Admin ID-token verification (`requireAuth`), sliding-window IP rate limiting, server-side Gemini AI triage (`/api/ai/analyze-incident`), and SOS dispatch receipt logging (`/api/sos/dispatch`).
- **Cloud Persistence & Access Control**: Firebase Auth (Google Sign-In) + Cloud Firestore (`firebase-blueprint.json` + Eight Pillars `firestore.rules` covering `profiles`, `trusted_contacts`, `journeys`, `incidents`, `emergency_alerts`, `route_history`, `incident_verifications`, `audit_logs`, and `sync_queue`).
- **Offline-First & Security**: IndexedDB encrypted vaults (`AES-GCM-256` via Web Crypto API), tamper-evident `SHA-256` hash-chained audit logs, downloadable regional road-network packs, local Dijkstra & A* routing, transparent client-side NLP & DBSCAN safety intelligence, and a 10-step idempotent sync engine with exponential backoff.

## Environment Variables (`.env.example`)

- `GEMINI_API_KEY`: Server-only key for `/api/ai/analyze-incident` (`gemini-4-hydrogen`). Never exposed to the browser.
- `APP_URL`: Runtime service URL.

## Commands

```bash
npm install
npm test          # Run Vitest unit/integration suite
npm run lint      # TypeScript type-check
npm run build     # Production Vite + PWA bundle
npm run dev       # Start Express + Vite dev server on port 3000
```
