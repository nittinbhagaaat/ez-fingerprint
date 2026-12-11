import {
  browserSupportsWebAuthn,
  platformAuthenticatorIsAvailable,
  startAuthentication,
  startRegistration,
  WebAuthnError,
} from '@simplewebauthn/browser';
import type {
  FingerprintAuthResult,
  FingerprintErrorCode,
  LoginStartResponse,
  RegisterStartResponse,
} from './types.js';

export type { FingerprintAuthResult, FingerprintErrorCode } from './types.js';

/**
 * Default Express middleware mount path used when `endpointUrl` is omitted.
 */
export const DEFAULT_ENDPOINT_URL = '/api/fingerprint';

/**
 * Optional advanced request settings that can be passed to `registerFingerprint`
 * or `loginWithFingerprint` instead of a plain `endpointUrl` string.
 */
export interface FingerprintClientOptions {
  /** Base URL where `fingerprintMiddleware` is mounted (default: `"/api/fingerprint"`). */
  endpointUrl?: string;
  /** Extra HTTP headers merged into fetch calls (e.g., CSRF tokens or Authorization headers). */
  headers?: Record<string, string>;
  /** Fetch credentials mode (default: `"same-origin"`). Use `"include"` for cross-origin cookies. */
  credentials?: RequestCredentials;
}

/**
 * Custom error thrown by `ez-fingerprint/client` with a human-readable message
 * and a machine-readable `code`.
 */
export class FingerprintError extends Error {
  public readonly code: FingerprintErrorCode;
  public readonly statusCode?: number;

  constructor(
    code: FingerprintErrorCode,
    message: string,
    options?: { cause?: unknown; statusCode?: number }
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'FingerprintError';
    this.code = code;
    this.statusCode = options?.statusCode;
  }
}

/**
 * Check whether the current device and browser support built-in biometric
 * authentication (Touch ID, Windows Hello, Android Biometrics, etc.).
 *
 * Safe to call during SSR (returns `false` when `window` is unavailable).
 */
export async function isFingerprintAvailable(): Promise<boolean> {
  if (typeof window === 'undefined' || !browserSupportsWebAuthn()) {
    return false;
  }

  try {
    return await platformAuthenticatorIsAvailable();
  } catch {
    return false;
  }
}

/**
 * Register a physical fingerprint / platform biometric credential for `username`.
 *
 * Triggers the OS biometric prompt (Touch ID, Windows Hello, Android Biometrics),
 * sends the signed attestation back to your Express server, and returns the
 * verified registration result.
 *
 * @param username - Unique username, email, or handle for the account.
 * @param endpointUrlOrOptions - Base URL of `fingerprintMiddleware` (default: `"/api/fingerprint"`)
 *   or an options object with `endpointUrl`, `headers`, and `credentials`.
 */
export async function registerFingerprint(
  username: string,
  endpointUrlOrOptions?: string | FingerprintClientOptions
): Promise<FingerprintAuthResult> {
  const cleanUsername = validateUsername(username);
  const clientOpts = normalizeClientOptions(endpointUrlOrOptions);

  await assertBiometricReady();

  // 1. Ask backend for FIDO2 registration options + a short-lived challenge
  const { options, challengeId } = await postJson<RegisterStartResponse>(
    `${clientOpts.endpointUrl}/register/start`,
    { username: cleanUsername },
    clientOpts
  );

  // 2. Prompt the user's physical fingerprint / platform authenticator
  let attestationResponse;
  try {
    attestationResponse = await startRegistration({ optionsJSON: options });
  } catch (err) {
    throw mapWebAuthnError(err, 'registration');
  }

  // 3. Send the cryptographic attestation to the backend for verification & storage
  return await postJson<FingerprintAuthResult>(
    `${clientOpts.endpointUrl}/register/finish`,
    {
      username: cleanUsername,
      challengeId,
      response: attestationResponse,
    },
    clientOpts
  );
}

/**
 * Authenticate an existing user using their registered physical fingerprint.
 *
 * Triggers the OS biometric prompt (Touch ID, Windows Hello, Android Biometrics),
 * sends the cryptographic assertion to your Express server, and returns the
 * verified login result.
 *
 * @param username - Unique username, email, or handle of the user logging in.
 * @param endpointUrlOrOptions - Base URL of `fingerprintMiddleware` (default: `"/api/fingerprint"`)
 *   or an options object with `endpointUrl`, `headers`, and `credentials`.
 */
export async function loginWithFingerprint(
  username: string,
  endpointUrlOrOptions?: string | FingerprintClientOptions
): Promise<FingerprintAuthResult> {
  const cleanUsername = validateUsername(username);
  const clientOpts = normalizeClientOptions(endpointUrlOrOptions);

  await assertBiometricReady();

  // 1. Ask backend for FIDO2 authentication options + a short-lived challenge
  const { options, challengeId } = await postJson<LoginStartResponse>(
    `${clientOpts.endpointUrl}/login/start`,
    { username: cleanUsername },
    clientOpts
  );

  // 2. Prompt the user's physical fingerprint / platform authenticator
  let assertionResponse;
  try {
    assertionResponse = await startAuthentication({ optionsJSON: options });
  } catch (err) {
    throw mapWebAuthnError(err, 'authentication');
  }

  // 3. Send the signed assertion to the backend for FIDO2 signature verification
  return await postJson<FingerprintAuthResult>(
    `${clientOpts.endpointUrl}/login/finish`,
    {
      username: cleanUsername,
      challengeId,
      response: assertionResponse,
    },
    clientOpts
  );
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function validateUsername(username: string): string {
  if (typeof username !== 'string' || username.trim().length === 0) {
    throw new FingerprintError('INVALID_INPUT', 'A non-empty username is required.');
  }
  return username.trim();
}

function normalizeClientOptions(
  endpointUrlOrOptions?: string | FingerprintClientOptions
): Required<Pick<FingerprintClientOptions, 'endpointUrl' | 'credentials'>> & {
  headers: Record<string, string>;
} {
  const opts =
    typeof endpointUrlOrOptions === 'string'
      ? { endpointUrl: endpointUrlOrOptions }
      : (endpointUrlOrOptions ?? {});

  const rawUrl = opts.endpointUrl ?? DEFAULT_ENDPOINT_URL;
  const normalizedUrl = rawUrl.replace(/\/+$/, '') || DEFAULT_ENDPOINT_URL;

  return {
    endpointUrl: normalizedUrl,
    headers: opts.headers ?? {},
    credentials: opts.credentials ?? 'same-origin',
  };
}

/**
 * Perform fast upfront checks so users receive clear, actionable errors before
 * hitting the server or triggering a WebAuthn ceremony.
 */
async function assertBiometricReady(): Promise<void> {
  if (typeof window === 'undefined' || !browserSupportsWebAuthn()) {
    throw new FingerprintError(
      'UNSUPPORTED_ENVIRONMENT',
      'Fingerprint authentication is not supported in this browser or environment.'
    );
  }

  // Browsers block WebAuthn on plain HTTP (except localhost / 127.0.0.1)
  if (!window.isSecureContext) {
    throw new FingerprintError(
      'INSECURE_CONTEXT',
      `Fingerprint authentication requires HTTPS (or http://localhost for local development). Current origin "${window.location.origin}" is not a secure context.`
    );
  }

  const available = await isFingerprintAvailable();
  if (!available) {
    throw new FingerprintError(
      'SENSOR_UNAVAILABLE',
      'No built-in fingerprint or biometric scanner (Touch ID, Windows Hello, Android Biometrics) was detected on this device.'
    );
  }
}

async function postJson<TResponse>(
  url: string,
  body: unknown,
  opts: { headers: Record<string, string>; credentials: RequestCredentials }
): Promise<TResponse> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: 'POST',
      credentials: opts.credentials,
      headers: {
        'Content-Type': 'application/json',
        ...opts.headers,
      },
      body: JSON.stringify(body),
    });
  } catch (err) {
    throw new FingerprintError(
      'NETWORK_ERROR',
      `Unable to reach the authentication server at "${url}". Check your network connection and endpoint URL.`,
      { cause: err }
    );
  }

  let data: Record<string, unknown> | null = null;
  try {
    data = (await response.json()) as Record<string, unknown>;
  } catch {
    data = null;
  }

  if (!response.ok) {
    const serverMessage =
      (typeof data?.error === 'string' && data.error) ||
      (typeof data?.message === 'string' && data.message) ||
      `Authentication server returned HTTP ${response.status} (${response.statusText}).`;

    const serverCode =
      typeof data?.code === 'string'
        ? (data.code as FingerprintErrorCode)
        : response.status === 404
          ? 'USER_NOT_FOUND'
          : 'SERVER_ERROR';

    throw new FingerprintError(serverCode, serverMessage, {
      statusCode: response.status,
    });
  }

  return data as TResponse;
}

/**
 * Translate raw DOMException / SimpleWebAuthn WebAuthnError codes into clear,
 * user-friendly messages.
 */
function mapWebAuthnError(err: unknown, phase: 'registration' | 'authentication'): FingerprintError {
  if (err instanceof FingerprintError) {
    return err;
  }

  const errorName = err instanceof Error ? err.name : '';
  const errorCode = err instanceof WebAuthnError ? err.code : '';
  const causeName =
    err instanceof WebAuthnError && err.cause instanceof Error ? err.cause.name : '';

  const effectiveName = causeName || errorName;

  if (
    errorCode === 'ERROR_CEREMONY_ABORTED' ||
    effectiveName === 'NotAllowedError' ||
    effectiveName === 'AbortError'
  ) {
    return new FingerprintError(
      'USER_CANCELED',
      `Fingerprint ${phase} was canceled or timed out. Please try again and complete the biometric prompt.`,
      { cause: err }
    );
  }

  if (
    errorCode === 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED' ||
    effectiveName === 'InvalidStateError'
  ) {
    return new FingerprintError(
      'ALREADY_REGISTERED',
      'This device already has a fingerprint registered for this account. Try logging in instead.',
      { cause: err }
    );
  }

  if (errorCode === 'ERROR_INVALID_DOMAIN' || errorCode === 'ERROR_INVALID_RP_ID' || effectiveName === 'SecurityError') {
    return new FingerprintError(
      'INSECURE_CONTEXT',
      'Security check failed: ensure the page is served over HTTPS (or localhost) and that the server rpID matches this domain.',
      { cause: err }
    );
  }

  if (
    errorCode === 'ERROR_AUTHENTICATOR_MISSING_USER_VERIFICATION_SUPPORT' ||
    errorCode === 'ERROR_AUTHENTICATOR_NO_SUPPORTED_PUBKEYCREDPARAMS_ALG' ||
    effectiveName === 'NotSupportedError'
  ) {
    return new FingerprintError(
      'SENSOR_UNAVAILABLE',
      'This device or browser does not support built-in biometric user verification.',
      { cause: err }
    );
  }

  if (effectiveName === 'ConstraintError') {
    return new FingerprintError(
      'BIOMETRIC_NOT_CONFIGURED',
      'Could not complete fingerprint verification. Make sure Touch ID, Windows Hello, or a device screen lock/biometric is enabled in your OS settings.',
      { cause: err }
    );
  }

  const fallbackMessage =
    err instanceof Error && err.message
      ? err.message
      : `An unexpected error occurred during fingerprint ${phase}.`;

  return new FingerprintError('UNKNOWN_ERROR', fallbackMessage, { cause: err });
}
