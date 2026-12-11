# ez-fingerprint

Zero-config TypeScript SDK and Express middleware for **physical biometric fingerprint authentication** (Touch ID, Windows Hello, Android Biometrics) via WebAuthn / Passkeys.

Integrate biometric registration and login into any website in under 10 lines of code — with zero `ArrayBuffer`, `Uint8Array`, `base64url`, or FIDO2 challenge boilerplate.

---

## What It Does (and What It Doesn't Do)

`ez-fingerprint` uses the W3C **WebAuthn / FIDO2** standard backed by `@simplewebauthn/browser` and `@simplewebauthn/server` to talk directly to your user's **built-in physical biometric hardware** (Apple Touch ID / Face ID, Windows Hello, Android BiometricPrompt).

- **Not browser fingerprinting / tracking:** It does **not** track users across websites or collect canvas/GPU/font hashes.
- **Hardware-enforced privacy:** Biometric data never leaves the user's device. Only a public cryptographic key and signed challenge are sent to your server.
- **Platform authenticators only:** Enforces `authenticatorAttachment: 'platform'` and `userVerification: 'required'` by default so the browser triggers the device's built-in fingerprint/biometric sensor instead of prompting for external USB keys.

---

## Prerequisites

- **Node.js `>= 22.0.0`** (required by `@simplewebauthn/server` v14)
- **Express `^4.18.0` or `^5.0.0`** on your backend
- **HTTPS in production:** Browsers strictly block WebAuthn on plain `http://` sites.
  - **Local development:** `http://localhost` and `http://127.0.0.1` are treated as secure contexts by browsers and work without TLS certificates.
  - **Production:** Your site must be served over `https://` (note: LAN IPs like `http://192.168.1.10` are **not** secure contexts).

---

## Step 1: Installation

```bash
npm install ez-fingerprint express
```

---

## Step 2: Backend Setup (Express)

Mount `fingerprintMiddleware` on your Express app. It automatically creates four `POST` routes:

- `POST /api/fingerprint/register/start`
- `POST /api/fingerprint/register/finish`
- `POST /api/fingerprint/login/start`
- `POST /api/fingerprint/login/finish`

```js
import express from 'express';
import { fingerprintMiddleware } from 'ez-fingerprint/server';

const app = express();
app.use(express.json());

// Replace with your real database (PostgreSQL, MongoDB, Prisma, etc.)
const users = new Map();

app.use(
  '/api/fingerprint',
  fingerprintMiddleware({
    rpName: 'My Awesome App',
    rpID: 'localhost', // Production: 'example.com' (no https:// or port)
    origin: 'http://localhost:3000', // Production: 'https://example.com'

    findUser: async (username) => users.get(username) ?? null,

    // Optional: automatically create the user record on first registration
    createUser: async (username) => {
      const user = { id: crypto.randomUUID(), username, credentials: [] };
      users.set(username, user);
      return user;
    },

    saveCredential: async (user, credential) => {
      // `credential.publicKey` is already a JSON-safe base64url string
      user.credentials.push(credential);
    },

    // Optional: update signature counter on every login to prevent replay attacks
    updateCounter: async (user, credentialId, newCounter) => {
      const cred = user.credentials.find((c) => c.id === credentialId);
      if (cred) cred.counter = newCounter;
    },
  })
);

app.listen(3000, () => console.log('Server running on http://localhost:3000'));
```

### Optional: Redis Challenge Store (Multi-Server Production)

By default, `fingerprintMiddleware` stores short-lived challenges in memory with a 5-minute TTL and automatic background cleanup. For horizontally scaled backends, pass a `challengeStore`:

```js
import { createClient } from 'redis';
import { fingerprintMiddleware } from 'ez-fingerprint/server';

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();

app.use(
  '/api/fingerprint',
  fingerprintMiddleware({
    rpName: 'My Awesome App',
    rpID: 'example.com',
    origin: 'https://example.com',
    findUser: async (username) => db.users.findUnique({ where: { username } }),
    saveCredential: async (user, credential) => db.credentials.create({ data: { userId: user.id, ...credential } }),
    challengeStore: {
      set: (key, value, ttlMs) => redis.set(key, value, { PX: ttlMs }),
      get: (key) => redis.get(key),
      delete: (key) => redis.del(key),
    },
  })
);
```

---

## Step 3: Frontend Setup

### Option A: Vanilla HTML / JavaScript (with Vite, Parcel, or ES Modules)

```html
<input id="username" placeholder="alice@example.com" />
<button id="register">Register Fingerprint</button>
<button id="login">Login with Fingerprint</button>

<script type="module">
  import {
    isFingerprintAvailable,
    registerFingerprint,
    loginWithFingerprint,
  } from 'ez-fingerprint/client';

  if (!(await isFingerprintAvailable())) {
    console.warn('No built-in fingerprint scanner detected on this device.');
  }

  document.getElementById('register').onclick = async () => {
    try {
      const username = document.getElementById('username').value;
      const result = await registerFingerprint(username);
      alert(`Fingerprint registered for ${result.user.username}!`);
    } catch (err) {
      alert(err.message);
    }
  };

  document.getElementById('login').onclick = async () => {
    try {
      const username = document.getElementById('username').value;
      const result = await loginWithFingerprint(username);
      alert(`Logged in as ${result.user.username}!`);
    } catch (err) {
      alert(err.message);
    }
  };
</script>
```

### Option B: React Example

```tsx
import { useEffect, useState } from 'react';
import {
  isFingerprintAvailable,
  registerFingerprint,
  loginWithFingerprint,
} from 'ez-fingerprint/client';

export function FingerprintAuth() {
  const [username, setUsername] = useState('');
  const [supported, setSupported] = useState(false);
  const [status, setStatus] = useState('');

  useEffect(() => {
    isFingerprintAvailable().then(setSupported);
  }, []);

  async function handleRegister() {
    try {
      const res = await registerFingerprint(username, '/api/fingerprint');
      setStatus(`Registered ${res.user.username}`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'Registration failed');
    }
  }

  async function handleLogin() {
    try {
      const res = await loginWithFingerprint(username, '/api/fingerprint');
      setStatus(`Welcome back, ${res.user.username}!`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'Login failed');
    }
  }

  return (
    <div>
      <p>{supported ? 'Biometrics available' : 'No biometric sensor detected'}</p>
      <input
        value={username}
        onChange={(e) => setUsername(e.target.value)}
        placeholder="Username"
      />
      <button onClick={handleRegister} disabled={!supported}>
        Register Fingerprint
      </button>
      <button onClick={handleLogin} disabled={!supported}>
        Login with Fingerprint
      </button>
      {status && <p>{status}</p>}
    </div>
  );
}
```

---

## API Reference

### Client SDK (`ez-fingerprint/client`)

| Function | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- |
| `isFingerprintAvailable` | `isFingerprintAvailable()` | `Promise<boolean>` | Checks `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`. Returns `false` in SSR or on unsupported browsers/devices. |
| `registerFingerprint` | `registerFingerprint(username, endpointUrl?)` | `Promise<FingerprintAuthResult>` | Triggers the OS biometric prompt and sends the attestation to `${endpointUrl}/register/finish`. Default `endpointUrl` is `'/api/fingerprint'`. |
| `loginWithFingerprint` | `loginWithFingerprint(username, endpointUrl?)` | `Promise<FingerprintAuthResult>` | Triggers the OS biometric prompt and verifies the FIDO2 signature via `${endpointUrl}/login/finish`. Default `endpointUrl` is `'/api/fingerprint'`. |

> **Tip:** The second parameter of `registerFingerprint` and `loginWithFingerprint` also accepts an options object `{ endpointUrl?, headers?, credentials? }` if you need custom auth/CSRF headers or cross-origin cookies (`credentials: 'include'`).

### Server Middleware (`ez-fingerprint/server`)

| Option | Type | Required | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `rpName` | `string` | Yes | — | Human-readable app name shown in OS biometric prompts. |
| `rpID` | `string` | Yes | — | Domain name without protocol or port (e.g., `'localhost'` or `'example.com'`). |
| `origin` | `string \| string[]` | Yes | — | Allowed origin URL(s) including protocol and port (e.g., `'http://localhost:3000'`). |
| `findUser` | `(username: string) => Promise<FingerprintUser \| null \| undefined>` | Yes | — | Looks up a user and their `credentials` array by username. |
| `saveCredential` | `(user: FingerprintUser, credential: StoredCredential) => Promise<void> \| void` | Yes | — | Persists a newly verified credential (`id`, `publicKey` base64url string, `counter`, `transports`). |
| `createUser` | `(username: string) => Promise<FingerprintUser>` | No | `undefined` | Auto-creates a user after successful biometric verification if `findUser` returned `null`. |
| `updateCounter` | `(user: FingerprintUser, credentialId: string, newCounter: number) => Promise<void> \| void` | No | Updates in-memory object | Persists the updated signature counter after each login. |
| `challengeStore` | `ChallengeStore` | No | `InMemoryChallengeStore` | Custom TTL store (`set`, `get`, `delete`) such as Redis for multi-instance servers. |
| `challengeTTLMs` | `number` | No | `300000` (5 min) | Expiration time in milliseconds for issued challenges. |
| `timeout` | `number` | No | `60000` (60 sec) | WebAuthn OS prompt timeout in milliseconds. |
| `onRegisterSuccess` | `(user, ctx) => Record<string, unknown> \| void` | No | `undefined` | Hook to attach custom response fields or set session cookies on registration. |
| `onLoginSuccess` | `(user, ctx) => Record<string, unknown> \| void` | No | `undefined` | Hook to attach a JWT or set a session cookie on successful login. |

---

## Troubleshooting Common Errors

| Error / Symptom | Error Code | Cause & Fix |
| :--- | :--- | :--- |
| `NotAllowedError` / *"Fingerprint ... was canceled or timed out"* | `USER_CANCELED` | The user dismissed the Touch ID / Windows Hello dialog, or the 60s timeout elapsed. Retry the action. |
| `SecurityError` / *"Fingerprint authentication requires HTTPS"* | `INSECURE_CONTEXT` | You are running on plain `http://` (e.g. `http://192.168.1.5:3000` or `http://my-site.com`). Use `http://localhost` locally or HTTPS in production, and verify `rpID` matches `window.location.hostname`. |
| *"No built-in fingerprint or biometric scanner was detected"* | `SENSOR_UNAVAILABLE` | The device has no platform authenticator (or the browser/OS does not expose one). Ensure Touch ID, Windows Hello, or Android Biometrics is enabled in OS settings. |
| `InvalidStateError` / *"This device already has a fingerprint registered"* | `ALREADY_REGISTERED` | The credential is already registered for that `username`. Prompt the user to log in instead. |
| `ConstraintError` / *"Could not complete fingerprint verification"* | `BIOMETRIC_NOT_CONFIGURED` | No fingerprint, PIN, or screen lock is configured in the OS settings. |
| HTTP `404` *"User ... was not found"* | `USER_NOT_FOUND` | `findUser(username)` returned `null` during login, or during registration without `createUser` configured. |
| HTTP `400` *"challenge expired or is invalid"* | `CHALLENGE_EXPIRED` | More than 5 minutes passed between `/start` and `/finish`, or the server restarted while using the in-memory store. Use Redis `challengeStore` in multi-server production. |

---

## Running the Included Example

```bash
npm install
npm run build
node examples/basic-app/server.js
```

Then open **http://localhost:3000** in a browser on a device with Touch ID, Windows Hello, or Android Biometrics.

## License

MIT
