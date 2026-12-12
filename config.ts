import type { Request, Response } from 'express';

export const DEFAULT_FRONTEND_URL = 'https://darkcreate.netlify.app/';

/**
 * Normalizes a base URL by trimming whitespace and stripping any trailing slashes
 * so joining paths never produces accidental double slashes (e.g. `https://darkcreate.netlify.app//api`).
 */
export function normalizeBaseUrl(rawUrl?: string | null, fallback = DEFAULT_FRONTEND_URL): string {
  try {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed || trimmed === 'MY_APP_URL' || trimmed === 'MY_FRONTEND_URL') {
      return fallback.replace(/\/+$/, '');
    }
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return fallback.replace(/\/+$/, '');
    }
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`.replace(/\/+$/, '');
  } catch {
    return fallback.replace(/\/+$/, '');
  }
}

/**
 * Safely joins a base URL and a path segment without double slashes.
 */
export function joinUrlPath(baseUrl: string, pathSegment = ''): string {
  try {
    const cleanBase = normalizeBaseUrl(baseUrl, DEFAULT_FRONTEND_URL);
    const cleanPath = String(pathSegment || '')
      .trim()
      .replace(/^\/+/, '');
    return cleanPath ? `${cleanBase}/${cleanPath}` : cleanBase;
  } catch {
    return DEFAULT_FRONTEND_URL;
  }
}

/**
 * Returns the primary configured frontend URL (`https://darkcreate.netlify.app` by default).
 */
export function getFrontendUrl(): string {
  try {
    const envFrontend =
      process.env.FRONTEND_URL ||
      process.env.PUBLIC_FRONTEND_URL ||
      process.env.CLIENT_ORIGIN ||
      DEFAULT_FRONTEND_URL;
    return normalizeBaseUrl(envFrontend, DEFAULT_FRONTEND_URL);
  } catch {
    return DEFAULT_FRONTEND_URL;
  }
}

/**
 * Returns the list of normalized allowed frontend origins for CORS & postMessage validation.
 * Always includes `https://darkcreate.netlify.app`.
 */
export function getAllowedOrigins(): string[] {
  try {
    const primaryFrontend = getFrontendUrl();
    const rawList = String(process.env.ALLOWED_ORIGINS || process.env.CORS_ALLOWED_ORIGINS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const defaults = [
      DEFAULT_FRONTEND_URL,
      primaryFrontend,
      'https://ais-dev-we3gwnlrenvt6v5ijwnbxu-384477474771.asia-southeast1.run.app',
      'https://ais-pre-we3gwnlrenvt6v5ijwnbxu-384477474771.asia-southeast1.run.app',
      'http://localhost:3000',
      'http://localhost:5173',
      'http://127.0.0.1:3000',
    ];

    if (process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL') {
      defaults.push(process.env.APP_URL);
    }

    const normalizedSet = new Set<string>();
    for (const item of [...defaults, ...rawList]) {
      const norm = normalizeBaseUrl(item, '');
      if (norm) normalizedSet.add(norm);
    }
    return Array.from(normalizedSet);
  } catch {
    return [DEFAULT_FRONTEND_URL];
  }
}

/**
 * Checks whether an incoming `Origin` header is permitted and returns the exact
 * normalized origin to echo in `Access-Control-Allow-Origin` (falling back to
 * `https://darkcreate.netlify.app` when no Origin header is present).
 */
export function resolveCorsOrigin(requestOrigin?: string | null): {
  allowed: boolean;
  allowOriginHeader: string;
  primaryFrontendUrl: string;
} {
  const primaryFrontendUrl = getFrontendUrl();
  try {
    if (!requestOrigin || !requestOrigin.trim()) {
      return {
        allowed: true,
        allowOriginHeader: primaryFrontendUrl,
        primaryFrontendUrl,
      };
    }

    const normalizedIncoming = normalizeBaseUrl(requestOrigin, '');
    if (!normalizedIncoming) {
      return {
        allowed: false,
        allowOriginHeader: primaryFrontendUrl,
        primaryFrontendUrl,
      };
    }

    const allowedOrigins = getAllowedOrigins();
    if (allowedOrigins.includes(normalizedIncoming)) {
      return {
        allowed: true,
        allowOriginHeader: normalizedIncoming,
        primaryFrontendUrl,
      };
    }

    const parsed = new URL(normalizedIncoming);
    const host = parsed.hostname.toLowerCase();
    // Allow Netlify deploy previews for darkcreate (`*--darkcreate.netlify.app`), AI Studio `.run.app`, and localhost
    if (
      host === 'darkcreate.netlify.app' ||
      host.endsWith('--darkcreate.netlify.app') ||
      host.endsWith('.netlify.app') ||
      host.endsWith('.run.app') ||
      host === 'localhost' ||
      host === '127.0.0.1'
    ) {
      return {
        allowed: true,
        allowOriginHeader: normalizedIncoming,
        primaryFrontendUrl,
      };
    }

    return {
      allowed: false,
      allowOriginHeader: primaryFrontendUrl,
      primaryFrontendUrl,
    };
  } catch {
    return {
      allowed: false,
      allowOriginHeader: primaryFrontendUrl,
      primaryFrontendUrl,
    };
  }
}

/**
 * Applies standardized CORS headers to any Express response so `https://darkcreate.netlify.app`
 * and preflight `OPTIONS` requests succeed cleanly.
 */
export function applyBackendCorsHeaders(req: Request, res: Response): string {
  const { allowOriginHeader } = resolveCorsOrigin(req.headers.origin);
  try {
    res.setHeader('Access-Control-Allow-Origin', allowOriginHeader);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Origin, X-Requested-With, Content-Type, Accept, Authorization, X-DarkCreate-Handshake, X-DarkCreate-Action, X-DarkCreate-Verification-Code, X-DarkCreate-Frontend-Origin'
    );
    res.setHeader('Access-Control-Max-Age', '86400');
  } catch {
    // Safe fallback if headers were already sent
  }
  return allowOriginHeader;
}

/**
 * Checks whether a raw backend environment variable is populated with a real value
 * (ignoring empty strings and placeholder literals like MY_... or your_..._here).
 */
export function isPopulatedBackendEnvValue(raw?: string | null): boolean {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) return false;
  if (
    /^MY_[A-Z0-9_]+$/i.test(trimmed) ||
    /^YOUR_[A-Z0-9_]+$/i.test(trimmed) ||
    /^your_[a-z0-9_]+_here$/i.test(trimmed) ||
    /^<[^>]+>$/.test(trimmed)
  ) {
    return false;
  }
  return true;
}

/**
 * Safely reads a backend environment variable by exact name from `process.env`
 * with optional fallback variable names and a default value (try/catch guarded).
 */
export function readBackendEnvVar(
  primaryKey: string,
  fallbackKeys: string[] = [],
  defaultValue = ''
): string {
  try {
    const keys = [primaryKey, ...fallbackKeys];
    for (const key of keys) {
      const candidate = process.env[key];
      if (isPopulatedBackendEnvValue(candidate)) {
        return String(candidate).trim().replace(/^["']|["']$/g, '');
      }
    }
    return defaultValue;
  } catch {
    return defaultValue;
  }
}

/**
 * Reads Firebase configuration from backend environment variables (`VITE_FIREBASE_*` or `FIREBASE_*`).
 * Never returns private keys to client responses.
 */
export function getBackendFirebaseConfig(): {
  configured: boolean;
  apiKey: string;
  authDomain: string;
  projectId: string;
  storageBucket: string;
  messagingSenderId: string;
  appId: string;
  measurementId: string;
  databaseURL: string;
  firestoreDatabaseId: string;
} {
  try {
    const apiKey = readBackendEnvVar('VITE_FIREBASE_API_KEY', ['FIREBASE_API_KEY']);
    const projectId = readBackendEnvVar('VITE_FIREBASE_PROJECT_ID', ['FIREBASE_PROJECT_ID']);
    const rawAuthDomain = readBackendEnvVar('VITE_FIREBASE_AUTH_DOMAIN', ['FIREBASE_AUTH_DOMAIN']);
    const authDomain = rawAuthDomain || (projectId ? `${projectId}.firebaseapp.com` : '');
    const rawStorageBucket = readBackendEnvVar('VITE_FIREBASE_STORAGE_BUCKET', [
      'FIREBASE_STORAGE_BUCKET',
    ]);
    const storageBucket =
      rawStorageBucket || (projectId ? `${projectId}.firebasestorage.app` : '');
    const messagingSenderId = readBackendEnvVar('VITE_FIREBASE_MESSAGING_SENDER_ID', [
      'FIREBASE_MESSAGING_SENDER_ID',
    ]);
    const appId = readBackendEnvVar('VITE_FIREBASE_APP_ID', ['FIREBASE_APP_ID']);
    const measurementId = readBackendEnvVar('VITE_FIREBASE_MEASUREMENT_ID', [
      'FIREBASE_MEASUREMENT_ID',
    ]);
    const databaseURL = readBackendEnvVar('VITE_FIREBASE_DATABASE_URL', ['FIREBASE_DATABASE_URL']);
    const firestoreDatabaseId = readBackendEnvVar(
      'VITE_FIREBASE_FIRESTORE_DATABASE_ID',
      ['FIREBASE_FIRESTORE_DATABASE_ID'],
      '(default)'
    );

    return {
      configured: Boolean(apiKey && (authDomain || projectId)),
      apiKey,
      authDomain,
      projectId,
      storageBucket,
      messagingSenderId,
      appId,
      measurementId,
      databaseURL,
      firestoreDatabaseId,
    };
  } catch {
    return {
      configured: false,
      apiKey: '',
      authDomain: '',
      projectId: '',
      storageBucket: '',
      messagingSenderId: '',
      appId: '',
      measurementId: '',
      databaseURL: '',
      firestoreDatabaseId: '(default)',
    };
  }
}

/**
 * Returns a client-safe summary of which environment variable names are populated on the backend
 * without ever exposing any secret values or private credentials.
 */
export function getBackendEnvStatus(): {
  frontendOrigin: string;
  allowedOrigins: string[];
  firebaseEnvConfigured: boolean;
  firebaseProjectId: string | null;
  populatedKeyNames: string[];
  missingFirebaseKeyNames: string[];
} {
  try {
    const fb = getBackendFirebaseConfig();
    const allTrackedKeys = [
      'FRONTEND_URL',
      'ALLOWED_ORIGINS',
      'APP_URL',
      'VITE_FIREBASE_API_KEY',
      'VITE_FIREBASE_AUTH_DOMAIN',
      'VITE_FIREBASE_PROJECT_ID',
      'VITE_FIREBASE_STORAGE_BUCKET',
      'VITE_FIREBASE_MESSAGING_SENDER_ID',
      'VITE_FIREBASE_APP_ID',
      'VITE_FIREBASE_MEASUREMENT_ID',
      'VITE_FIREBASE_DATABASE_URL',
      'VITE_FIREBASE_FIRESTORE_DATABASE_ID',
      'GEMINI_API_KEY',
      'DARK_CREATE_ADMIN_PASSCODE',
      'OAUTH_GOOGLE_CLIENT_ID',
      'OAUTH_FACEBOOK_CLIENT_ID',
      'OAUTH_TWITTER_CLIENT_ID',
      'OAUTH_GITHUB_CLIENT_ID',
      'EMAIL_RELAY_WEBHOOK_URL',
      'OTP_EMAIL_WEBHOOK_URL',
      'BUILD_WORKER_URL',
      'GITHUB_ACTIONS_WEBHOOK_URL',
      'GITHUB_PAT',
      'GITHUB_REPO',
      'GITHUB_WORKFLOW_ID',
      'GITHUB_REF',
    ];

    const populatedKeyNames = allTrackedKeys.filter((k) =>
      Boolean(readBackendEnvVar(k, [k.replace(/^VITE_/, '')]))
    );

    const missingFirebaseKeyNames = [
      'VITE_FIREBASE_API_KEY',
      'VITE_FIREBASE_AUTH_DOMAIN',
      'VITE_FIREBASE_PROJECT_ID',
    ].filter((k) => !readBackendEnvVar(k, [k.replace(/^VITE_/, '')]));

    return {
      frontendOrigin: getFrontendUrl(),
      allowedOrigins: getAllowedOrigins(),
      firebaseEnvConfigured: fb.configured,
      firebaseProjectId: fb.projectId || null,
      populatedKeyNames,
      missingFirebaseKeyNames,
    };
  } catch {
    return {
      frontendOrigin: DEFAULT_FRONTEND_URL,
      allowedOrigins: [DEFAULT_FRONTEND_URL],
      firebaseEnvConfigured: false,
      firebaseProjectId: null,
      populatedKeyNames: [],
      missingFirebaseKeyNames: [
        'VITE_FIREBASE_API_KEY',
        'VITE_FIREBASE_AUTH_DOMAIN',
        'VITE_FIREBASE_PROJECT_ID',
      ],
    };
  }
}

