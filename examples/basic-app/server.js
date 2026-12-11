import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
// In your own project after `npm install ez-fingerprint`, import from 'ez-fingerprint/server'
import { fingerprintMiddleware } from '../../dist/server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 4000);
const RAW_ORIGIN =
  process.env.ORIGIN ??
  process.env.RENDER_EXTERNAL_URL ??
  (process.env.RAILWAY_PUBLIC_DOMAIN ? `https://${process.env.RAILWAY_PUBLIC_DOMAIN}` : undefined) ??
  `http://localhost:${PORT}`;
const ORIGIN = new URL(RAW_ORIGIN).origin;
const RP_ID = process.env.RP_ID ?? new URL(ORIGIN).hostname;

/**
 * Simple in-memory user store for demonstration purposes.
 * Replace with PostgreSQL, MongoDB, Prisma, etc. in production.
 *
 * Map<username, { id: string, username: string, credentials: StoredCredential[] }>
 */
const users = new Map();

const app = express();
app.use(express.json());

// Mount the fingerprint middleware — automatically creates:
//   POST /api/fingerprint/register/start
//   POST /api/fingerprint/register/finish
//   POST /api/fingerprint/login/start
//   POST /api/fingerprint/login/finish
app.use(
  '/api/fingerprint',
  fingerprintMiddleware({
    rpName: 'EZ Fingerprint Demo',
    rpID: RP_ID,
    origin: ORIGIN,

    findUser: async (username) => {
      return users.get(username.toLowerCase()) ?? null;
    },

    createUser: async (username) => {
      const key = username.toLowerCase();
      const newUser = {
        id: randomUUID(),
        username,
        credentials: [],
      };
      users.set(key, newUser);
      return newUser;
    },

    saveCredential: async (user, credential) => {
      const record = users.get(user.username.toLowerCase());
      if (!record) {
        throw new Error(`User "${user.username}" not found.`);
      }
      record.credentials.push(credential);
    },

    updateCounter: async (user, credentialId, newCounter) => {
      const record = users.get(user.username.toLowerCase());
      const cred = record?.credentials.find((c) => c.id === credentialId);
      if (cred) {
        cred.counter = newCounter;
      }
    },

    onLoginSuccess: async (user) => {
      // Optionally issue a JWT or set a session cookie here
      return { loggedInAt: new Date().toISOString() };
    },
  })
);

// Serve the browser SDK directly so this demo runs with zero frontend build tools
app.get('/ez-fingerprint/client.js', (_req, res) => {
  res.sendFile(path.resolve(__dirname, '../../dist/client.js'));
});

// Serve the demo HTML page
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Debug helper to inspect registered users in memory
app.get('/api/users', (_req, res) => {
  const list = Array.from(users.values()).map((u) => ({
    id: u.id,
    username: u.username,
    credentialCount: u.credentials.length,
  }));
  res.json({ users: list });
});

app.listen(PORT, () => {
  console.log(`EZ Fingerprint demo running on port ${PORT} (origin: ${ORIGIN}, rpID: ${RP_ID})`);
});
