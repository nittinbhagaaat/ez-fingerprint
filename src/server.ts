import { createHash, randomUUID } from 'node:crypto';
import express, { type Request, type Response, type Router } from 'express';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import type {
  ChallengeStore,
  FingerprintAuthResult,
  FingerprintErrorCode,
  FingerprintUser,
  StoredCredential,
} from './types.js';

export type { ChallengeStore, FingerprintAuthResult, FingerprintUser, StoredCredential } from './types.js';

/**
 * Configuration options for `fingerprintMiddleware`.
 */
export interface FingerprintMiddlewareOptions {
  /** Human-readable name of your website/app shown in OS biometric dialogs (e.g., `"Acme App"`). */
  rpName: string;
  /** Relying Party ID — the domain name without protocol or port (e.g., `"localhost"` or `"app.example.com"`). */
  rpID: string;
  /** Expected browser origin(s) with protocol and port if non-standard (e.g., `"http://localhost:3000"` or `"https://app.example.com"`). */
  origin: string | string[];
  /** Look up a user and their previously stored credentials by username. */
  findUser: (
    username: string
  ) => Promise<FingerprintUser | null | undefined> | FingerprintUser | null | undefined;
  /** Persist a newly registered biometric credential for the user. */
  saveCredential: (
    user: FingerprintUser,
    credential: StoredCredential
  ) => Promise<void> | void;
  /**
   * Optional hook to create a user automatically if `findUser(username)` returns `null`/`undefined`
   * during registration. Called only after biometric verification succeeds.
   */
  createUser?: (username: string) => Promise<FingerprintUser> | FingerprintUser;
  /**
   * Optional hook to persist the updated FIDO2 signature counter after a successful login
   * (recommended in production to prevent credential cloning/replay attacks).
   */
  updateCounter?: (
    user: FingerprintUser,
    credentialId: string,
    newCounter: number
  ) => Promise<void> | void;
  /**
   * Optional custom challenge store (e.g., Redis) for multi-instance deployments.
   * Defaults to an in-memory TTL store with automatic periodic cleanup.
   */
  challengeStore?: ChallengeStore;
  /** Challenge expiration window in milliseconds (default: `300000` / 5 minutes). */
  challengeTTLMs?: number;
  /** WebAuthn OS prompt timeout in milliseconds (default: `60000` / 60 seconds). */
  timeout?: number;
  /**
   * Optional hook called after successful registration. Any returned object properties
   * are merged into the JSON response (e.g., `{ token }` or setting a session cookie on `res`).
   */
  onRegisterSuccess?: (
    user: FingerprintUser,
    context: { credential: StoredCredential; req: Request; res: Response }
  ) => Promise<Record<string, unknown> | void> | Record<string, unknown> | void;
  /**
   * Optional hook called after successful login. Any returned object properties
   * are merged into the JSON response (e.g., `{ token }` or setting a session cookie on `res`).
   */
  onLoginSuccess?: (
    user: FingerprintUser,
    context: { credentialId: string; newCounter: number; req: Request; res: Response }
  ) => Promise<Record<string, unknown> | void> | Record<string, unknown> | void;
}

interface StoredChallengePayload {
  challenge: string;
  username: string;
  userId?: string;
  ceremony: 'register' | 'login';
}

interface InMemoryEntry {
  value: string;
  expiresAt: number;
}

/**
 * Default in-memory challenge store with lazy expiry checks and periodic background cleanup.
 */
export class InMemoryChallengeStore implements ChallengeStore {
  private readonly entries = new Map<string, InMemoryEntry>();
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(cleanupIntervalMs = 60_000) {
    this.cleanupTimer = setInterval(() => {
      this.purgeExpired();
    }, cleanupIntervalMs);

    // Allow the Node.js process to exit cleanly even if the interval is active
    if (typeof this.cleanupTimer.unref === 'function') {
      this.cleanupTimer.unref();
    }
  }

  set(key: string, value: string, ttlMs: number): void {
    this.entries.set(key, {
      value,
      expiresAt: Date.now() + ttlMs,
    });
  }

  get(key: string): string | null {
    const entry = this.entries.get(key);
    if (!entry) {
      return null;
    }

    if (Date.now() > entry.expiresAt) {
      this.entries.delete(key);
      return null;
    }

    return entry.value;
  }

  delete(key: string): void {
    this.entries.delete(key);
  }

  /** Remove all expired challenge entries from memory. */
  purgeExpired(): number {
    const now = Date.now();
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (now > entry.expiresAt) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /** Stop the background cleanup timer (useful in tests or graceful shutdown). */
  destroy(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.entries.clear();
  }
}

/**
 * Express middleware router that mounts all four FIDO2/WebAuthn fingerprint endpoints:
 * - `POST /register/start`
 * - `POST /register/finish`
 * - `POST /login/start`
 * - `POST /login/finish`
 *
 * Enforces `authenticatorAttachment: 'platform'` and `userVerification: 'required'`
 * so only the device's built-in physical biometric scanner is used.
 */
export function fingerprintMiddleware(options: FingerprintMiddlewareOptions): Router {
  validateOptions(options);

  const {
    rpName,
    rpID,
    origin,
    findUser,
    saveCredential,
    createUser,
    updateCounter,
    challengeStore = new InMemoryChallengeStore(),
    challengeTTLMs = 5 * 60 * 1000,
    timeout = 60_000,
    onRegisterSuccess,
    onLoginSuccess,
  } = options;

  const router = express.Router();

  // Ensure JSON request bodies are parsed even if the host app did not mount express.json() first
  router.use(express.json());

  /**
   * POST /register/start
   * Generates WebAuthn registration options constrained to built-in platform biometrics.
   */
  router.post('/register/start', async (req: Request, res: Response) => {
    try {
      const username = extractUsername(req.body);
      if (!username) {
        return sendError(res, 400, 'INVALID_USERNAME', 'A non-empty username is required.');
      }

      const existingUser = await findUser(username);
      if (!existingUser && !createUser) {
        return sendError(
          res,
          404,
          'USER_NOT_FOUND',
          `User "${username}" was not found. Create the user account first or provide a createUser handler.`
        );
      }

      const existingCredentials = existingUser?.credentials ?? [];
      const userIdSeed = existingUser?.id ?? `pending:${username}`;

      const registrationOptions = await generateRegistrationOptions({
        rpName,
        rpID,
        userName: username,
        userID: toWebAuthnUserId(userIdSeed),
        userDisplayName: existingUser?.displayName ?? username,
        timeout,
        attestationType: 'none',
        excludeCredentials: existingCredentials.map((cred) => ({
          id: cred.id,
          transports: cred.transports,
        })),
        // Enforce built-in physical biometric hardware (Touch ID, Windows Hello, Android Biometrics)
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred',
        },
        preferredAuthenticatorType: 'localDevice',
      });

      const challengeId = randomUUID();
      const payload: StoredChallengePayload = {
        challenge: registrationOptions.challenge,
        username,
        userId: existingUser?.id,
        ceremony: 'register',
      };

      await challengeStore.set(
        buildChallengeKey('register', challengeId),
        JSON.stringify(payload),
        challengeTTLMs
      );

      return res.json({
        options: registrationOptions,
        challengeId,
      });
    } catch (err) {
      return handleUnexpectedError(res, err, 'Failed to initialize fingerprint registration.');
    }
  });

  /**
   * POST /register/finish
   * Verifies the FIDO2 attestation response and persists the new public key credential.
   */
  router.post('/register/finish', async (req: Request, res: Response) => {
    try {
      const username = extractUsername(req.body);
      const challengeId = typeof req.body?.challengeId === 'string' ? req.body.challengeId : '';
      const attestation = req.body?.response as RegistrationResponseJSON | undefined;

      if (!username || !challengeId || !attestation) {
        return sendError(
          res,
          400,
          'INVALID_INPUT',
          'Request body must include username, challengeId, and response.'
        );
      }

      const stored = await consumeChallenge(challengeStore, 'register', challengeId);
      if (!stored || stored.username !== username || stored.ceremony !== 'register') {
        return sendError(
          res,
          400,
          'CHALLENGE_EXPIRED',
          'Registration challenge expired or is invalid. Please restart fingerprint registration.'
        );
      }

      let verification;
      try {
        verification = await verifyRegistrationResponse({
          response: attestation,
          expectedChallenge: stored.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          requireUserVerification: true,
        });
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Fingerprint registration verification failed.';
        return sendError(res, 401, 'VERIFICATION_FAILED', message);
      }

      if (!verification.verified || !verification.registrationInfo) {
        return sendError(
          res,
          401,
          'VERIFICATION_FAILED',
          'Fingerprint registration could not be verified.'
        );
      }

      let user = await findUser(username);
      if (!user) {
        if (!createUser) {
          return sendError(
            res,
            404,
            'USER_NOT_FOUND',
            `User "${username}" was not found.`
          );
        }
        user = await createUser(username);
      }

      const { registrationInfo } = verification;
      const storedCredential: StoredCredential = {
        id: registrationInfo.credential.id,
        publicKey: isoBase64URL.fromBuffer(registrationInfo.credential.publicKey),
        counter: registrationInfo.credential.counter,
        transports: registrationInfo.credential.transports,
        deviceType: registrationInfo.credentialDeviceType,
        backedUp: registrationInfo.credentialBackedUp,
        aaguid: registrationInfo.aaguid,
      };

      await saveCredential(user, storedCredential);

      const extra = onRegisterSuccess
        ? ((await onRegisterSuccess(user, { credential: storedCredential, req, res })) ?? {})
        : {};

      const result: FingerprintAuthResult = {
        ...extra,
        verified: true,
        user: {
          id: user.id,
          username: user.username,
          ...(user.displayName ? { displayName: user.displayName } : {}),
        },
        credentialId: storedCredential.id,
        message: 'Fingerprint registered successfully.',
      };

      return res.json(result);
    } catch (err) {
      return handleUnexpectedError(res, err, 'Failed to complete fingerprint registration.');
    }
  });

  /**
   * POST /login/start
   * Generates WebAuthn authentication options for the user's registered credentials.
   */
  router.post('/login/start', async (req: Request, res: Response) => {
    try {
      const username = extractUsername(req.body);
      if (!username) {
        return sendError(res, 400, 'INVALID_USERNAME', 'A non-empty username is required.');
      }

      const user = await findUser(username);
      if (!user) {
        return sendError(
          res,
          404,
          'USER_NOT_FOUND',
          `User "${username}" was not found. Please register first.`
        );
      }

      const credentials = user.credentials ?? [];
      if (credentials.length === 0) {
        return sendError(
          res,
          404,
          'CREDENTIAL_NOT_FOUND',
          `No fingerprint is registered for "${username}". Please register a fingerprint first.`
        );
      }

      const authenticationOptions = await generateAuthenticationOptions({
        rpID,
        timeout,
        userVerification: 'required',
        allowCredentials: credentials.map((cred) => ({
          id: cred.id,
          transports: cred.transports,
        })),
      });

      const challengeId = randomUUID();
      const payload: StoredChallengePayload = {
        challenge: authenticationOptions.challenge,
        username,
        userId: user.id,
        ceremony: 'login',
      };

      await challengeStore.set(
        buildChallengeKey('login', challengeId),
        JSON.stringify(payload),
        challengeTTLMs
      );

      return res.json({
        options: authenticationOptions,
        challengeId,
      });
    } catch (err) {
      return handleUnexpectedError(res, err, 'Failed to initialize fingerprint login.');
    }
  });

  /**
   * POST /login/finish
   * Verifies the FIDO2 assertion signature and updates the credential's signature counter.
   */
  router.post('/login/finish', async (req: Request, res: Response) => {
    try {
      const username = extractUsername(req.body);
      const challengeId = typeof req.body?.challengeId === 'string' ? req.body.challengeId : '';
      const assertion = req.body?.response as AuthenticationResponseJSON | undefined;

      if (!username || !challengeId || !assertion) {
        return sendError(
          res,
          400,
          'INVALID_INPUT',
          'Request body must include username, challengeId, and response.'
        );
      }

      const stored = await consumeChallenge(challengeStore, 'login', challengeId);
      if (!stored || stored.username !== username || stored.ceremony !== 'login') {
        return sendError(
          res,
          400,
          'CHALLENGE_EXPIRED',
          'Login challenge expired or is invalid. Please try logging in again.'
        );
      }

      const user = await findUser(username);
      if (!user) {
        return sendError(res, 404, 'USER_NOT_FOUND', `User "${username}" was not found.`);
      }

      const matchingCredential = (user.credentials ?? []).find((cred) => cred.id === assertion.id);
      if (!matchingCredential) {
        return sendError(
          res,
          401,
          'CREDENTIAL_MISMATCH',
          'The presented fingerprint credential does not belong to this account.'
        );
      }

      let verification;
      try {
        verification = await verifyAuthenticationResponse({
          response: assertion,
          expectedChallenge: stored.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          requireUserVerification: true,
          credential: {
            id: matchingCredential.id,
            publicKey: normalizePublicKey(matchingCredential.publicKey),
            counter: matchingCredential.counter,
            transports: matchingCredential.transports,
          },
        });
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Fingerprint signature verification failed.';
        return sendError(res, 401, 'VERIFICATION_FAILED', message);
      }

      if (!verification.verified) {
        return sendError(res, 401, 'VERIFICATION_FAILED', 'Fingerprint verification failed.');
      }

      const { newCounter, credentialID } = verification.authenticationInfo;

      if (updateCounter) {
        await updateCounter(user, credentialID, newCounter);
      } else {
        // Keep in-memory objects synchronized when no explicit updateCounter hook is provided
        matchingCredential.counter = newCounter;
      }

      const extra = onLoginSuccess
        ? ((await onLoginSuccess(user, { credentialId: credentialID, newCounter, req, res })) ?? {})
        : {};

      const result: FingerprintAuthResult = {
        ...extra,
        verified: true,
        user: {
          id: user.id,
          username: user.username,
          ...(user.displayName ? { displayName: user.displayName } : {}),
        },
        credentialId: credentialID,
        message: 'Fingerprint verified successfully.',
      };

      return res.json(result);
    } catch (err) {
      return handleUnexpectedError(res, err, 'Failed to complete fingerprint login.');
    }
  });

  return router;
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function validateOptions(options: FingerprintMiddlewareOptions): void {
  if (!options || typeof options !== 'object') {
    throw new TypeError('fingerprintMiddleware requires an options object.');
  }
  if (!options.rpName || typeof options.rpName !== 'string') {
    throw new TypeError('fingerprintMiddleware requires a non-empty "rpName" string.');
  }
  if (!options.rpID || typeof options.rpID !== 'string') {
    throw new TypeError('fingerprintMiddleware requires a non-empty "rpID" string.');
  }
  if (
    !options.origin ||
    (typeof options.origin !== 'string' && !Array.isArray(options.origin))
  ) {
    throw new TypeError('fingerprintMiddleware requires an "origin" string or string[].');
  }
  if (typeof options.findUser !== 'function') {
    throw new TypeError('fingerprintMiddleware requires a "findUser" function.');
  }
  if (typeof options.saveCredential !== 'function') {
    throw new TypeError('fingerprintMiddleware requires a "saveCredential" function.');
  }
}

function extractUsername(body: unknown): string | null {
  if (!body || typeof body !== 'object') {
    return null;
  }
  const raw = (body as Record<string, unknown>).username;
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function buildChallengeKey(ceremony: 'register' | 'login', challengeId: string): string {
  return `ezfp:${ceremony}:${challengeId}`;
}

async function consumeChallenge(
  store: ChallengeStore,
  ceremony: 'register' | 'login',
  challengeId: string
): Promise<StoredChallengePayload | null> {
  const key = buildChallengeKey(ceremony, challengeId);
  const raw = await store.get(key);
  // Always delete immediately so a challenge can never be replayed
  await store.delete(key);

  if (!raw) {
    return null;
  }

  try {
    return JSON.parse(raw) as StoredChallengePayload;
  } catch {
    return null;
  }
}

/**
 * Derive a deterministic 32-byte WebAuthn user handle from an arbitrary user ID string.
 * Meets the WebAuthn spec requirement (<= 64 bytes, no raw PII).
 */
function toWebAuthnUserId(userId: string): Uint8Array<ArrayBuffer> {
  const digest = createHash('sha256').update(userId).digest();
  const copy = new Uint8Array(digest.length);
  copy.set(digest);
  return copy;
}

function normalizePublicKey(publicKey: Base64URLString | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof publicKey === 'string') {
    return isoBase64URL.toBuffer(publicKey);
  }
  const copy = new Uint8Array(publicKey.byteLength);
  copy.set(publicKey);
  return copy;
}

function sendError(
  res: Response,
  statusCode: number,
  code: FingerprintErrorCode,
  message: string
): Response {
  return res.status(statusCode).json({
    verified: false,
    code,
    error: message,
  });
}

function handleUnexpectedError(res: Response, err: unknown, fallbackMessage: string): Response {
  const message = err instanceof Error && err.message ? err.message : fallbackMessage;
  return sendError(res, 500, 'SERVER_ERROR', message);
}
