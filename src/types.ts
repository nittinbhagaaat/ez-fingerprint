import type {
  AuthenticationResponseJSON,
  Base64URLString,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';

/**
 * A WebAuthn credential stored for a user in your database.
 * Binary fields are represented as URL-safe Base64 strings so they serialize cleanly to JSON,
 * SQL, MongoDB, or Redis.
 */
export interface StoredCredential {
  /** Base64URL-encoded credential ID returned by the authenticator. */
  id: Base64URLString;
  /** Base64URL-encoded COSE public key (or raw Uint8Array when reading from legacy stores). */
  publicKey: Base64URLString | Uint8Array;
  /** Signature counter used by FIDO2 authenticators to detect cloned credentials. */
  counter: number;
  /** Optional authenticator transports reported during registration (e.g., `["internal"]`). */
  transports?: string[];
  /** Whether the credential is single-device or multi-device (synced passkey). */
  deviceType?: 'singleDevice' | 'multiDevice';
  /** Whether the credential has been backed up to a cloud provider. */
  backedUp?: boolean;
  /** Authenticator Attestation GUID identifying the hardware/platform type. */
  aaguid?: string;
}

/**
 * Minimal user shape expected from `findUser(username)`.
 */
export interface FingerprintUser {
  /** Unique user identifier in your application. */
  id: string;
  /** Username, email, or handle used to identify the user. */
  username: string;
  /** Optional human-readable display name shown in OS biometric prompts. */
  displayName?: string;
  /** Previously registered fingerprint credentials belonging to this user. */
  credentials?: StoredCredential[];
  /** Allow additional application-specific user fields. */
  [key: string]: unknown;
}

/**
 * Pluggable key-value store for short-lived WebAuthn challenges (e.g., Redis).
 */
export interface ChallengeStore {
  /** Store a serialized challenge entry with a time-to-live in milliseconds. */
  set(key: string, value: string, ttlMs: number): Promise<void> | void;
  /** Retrieve a serialized challenge entry by key, or `null`/`undefined` if missing or expired. */
  get(key: string): Promise<string | null | undefined> | string | null | undefined;
  /** Delete a challenge entry immediately after consumption to prevent replay attacks. */
  delete(key: string): Promise<void> | void;
}

/**
 * Standard machine-readable error codes returned by `ez-fingerprint`.
 */
export type FingerprintErrorCode =
  | 'UNSUPPORTED_ENVIRONMENT'
  | 'INSECURE_CONTEXT'
  | 'SENSOR_UNAVAILABLE'
  | 'USER_CANCELED'
  | 'ALREADY_REGISTERED'
  | 'BIOMETRIC_NOT_CONFIGURED'
  | 'INVALID_INPUT'
  | 'INVALID_USERNAME'
  | 'USER_NOT_FOUND'
  | 'CREDENTIAL_NOT_FOUND'
  | 'CREDENTIAL_MISMATCH'
  | 'CHALLENGE_EXPIRED'
  | 'VERIFICATION_FAILED'
  | 'NETWORK_ERROR'
  | 'SERVER_ERROR'
  | 'UNKNOWN_ERROR';

/**
 * Payload returned by `/register/start` and `/login/start`.
 */
export interface StartCeremonyResponse<TOptions> {
  options: TOptions;
  challengeId: string;
}

export type RegisterStartResponse = StartCeremonyResponse<PublicKeyCredentialCreationOptionsJSON>;
export type LoginStartResponse = StartCeremonyResponse<PublicKeyCredentialRequestOptionsJSON>;

/**
 * Payload sent to `/register/finish`.
 */
export interface RegisterFinishRequest {
  username: string;
  challengeId: string;
  response: RegistrationResponseJSON;
}

/**
 * Payload sent to `/login/finish`.
 */
export interface LoginFinishRequest {
  username: string;
  challengeId: string;
  response: AuthenticationResponseJSON;
}

/**
 * Result returned by `registerFingerprint()` and `loginWithFingerprint()`.
 */
export interface FingerprintAuthResult {
  /** `true` when the FIDO2 cryptographic verification succeeded. */
  verified: boolean;
  /** Authenticated user summary returned by the server. */
  user: {
    id: string;
    username: string;
    displayName?: string;
  };
  /** Base64URL credential ID used in the ceremony. */
  credentialId: string;
  /** Human-readable status message. */
  message: string;
  /** Any extra properties returned by `onRegisterSuccess` / `onLoginSuccess`. */
  [key: string]: unknown;
}
