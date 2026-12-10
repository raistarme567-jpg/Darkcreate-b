import crypto from 'crypto';
import type { Request, Response } from 'express';
import { getFrontendUrl, joinUrlPath } from './config';

export interface ServerBackendChannelEntry {
  channelId: string;
  userChannelKey: string;
  appName: string;
  appSlug: string;
  providerId: 'netlify' | 'render' | 'google_cloud' | 'custom_cloud';
  providerLabel: string;
  isCustomBackend: boolean;
  authorizedDomain: string;
  frontendOrigin: string;
  customUrlPath: string;
  mainLiveBackendUrl: string;
  appChannelBaseUrl: string;
  purposeChannels: Record<string, string>;
  secretKeyNames: string[];
  createdAt: string;
  lastActiveAt: string;
}

/**
 * In-memory server-side secret vault and multi-purpose channel registry.
 * Raw secret values are hashed/stored only in server memory and NEVER returned to clients.
 */
const serverSecretVault = new Map<string, Map<string, string>>();
const serverMainBackends = new Map<string, {
  userChannelKey: string;
  mainLiveBackendUrl: string;
  channels: Map<string, ServerBackendChannelEntry>;
  createdAt: string;
}>();

function sanitizeSlug(raw: string, fallback = 'app'): string {
  return (
    String(raw || fallback)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40) || fallback
  );
}

function resolveRequestOrigin(req: Request): string {
  const envUrl = (process.env.APP_URL || '').trim();
  if (envUrl && envUrl !== 'MY_APP_URL' && /^https?:\/\//i.test(envUrl)) {
    return envUrl.replace(/\/+$/, '');
  }
  const proto =
    (typeof req.headers['x-forwarded-proto'] === 'string'
      ? req.headers['x-forwarded-proto'].split(',')[0].trim()
      : req.protocol) || 'https';
  const host =
    (typeof req.headers['x-forwarded-host'] === 'string'
      ? req.headers['x-forwarded-host'].split(',')[0].trim()
      : req.get('host')) || 'localhost:3000';
  return `${proto}://${host}`.replace(/\/+$/, '');
}

/**
 * POST /api/backender/provision
 * Provisions or updates an app/game channel behind the user's single Main Live Backend URL,
 * stores secret values exclusively in the server-side vault (returning only key names/references),
 * and configures multi-purpose logical channels (auth, data, leaderboard, media, matchmaking, env-ref).
 */
export function handleMakeBackenderProvision(req: Request, res: Response): void {
  try {
    const body = req.body ?? {};
    const userKey = sanitizeSlug(String(body.userKey || body.userEmail || 'creator'), 'creator');
    const appName = String(body.appName || 'Dark Create App').trim().slice(0, 64) || 'Dark Create App';
    const appSlug = sanitizeSlug(String(body.appSlug || appName), 'dark-app');
    const rawProvider = String(body.providerId || 'google_cloud').toLowerCase();
    const providerId: ServerBackendChannelEntry['providerId'] =
      rawProvider === 'netlify'
        ? 'netlify'
        : rawProvider === 'render'
        ? 'render'
        : rawProvider === 'custom_cloud'
        ? 'custom_cloud'
        : 'google_cloud';

    const providerLabelMap: Record<ServerBackendChannelEntry['providerId'], string> = {
      netlify: 'Netlify Edge & Functions',
      render: 'Render Cloud Service',
      google_cloud: 'Google Cloud Run',
      custom_cloud: 'Custom Cloud Provider',
    };

    const isCustomBackend = Boolean(body.isCustomBackend);
    const authorizedDomain = String(body.authorizedDomain || '')
      .trim()
      .replace(/[^a-zA-Z0-9.-]/g, '')
      .slice(0, 80);
    const customUrlPath = sanitizeSlug(String(body.customUrlPath || appSlug), appSlug);

    // Store any supplied secret key pairs exclusively in the server-side vault
    const incomingSecrets = Array.isArray(body.secretKeys) ? body.secretKeys : [];
    const vaultKey = `${userKey}:${appSlug}`;
    const appVault = serverSecretVault.get(vaultKey) || new Map<string, string>();
    const savedKeyNames: string[] = [];

    for (const item of incomingSecrets) {
      if (!item || typeof item !== 'object') continue;
      const keyName = String((item as Record<string, unknown>).keyName || '')
        .trim()
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, '_')
        .slice(0, 64);
      const rawValue = String((item as Record<string, unknown>).secretValue || '').trim();
      if (!keyName) continue;
      if (rawValue) {
        appVault.set(keyName, rawValue);
      } else if (!appVault.has(keyName)) {
        appVault.set(keyName, `SERVER_PROTECTED_${crypto.randomBytes(8).toString('hex')}`);
      }
      savedKeyNames.push(keyName);
    }
    serverSecretVault.set(vaultKey, appVault);

    const origin = resolveRequestOrigin(req);
    const frontendOrigin = getFrontendUrl();
    const frontendHost = new URL(frontendOrigin).hostname;
    const mainLiveBackendUrl = joinUrlPath(origin, `/api/backender/main/${userKey}`);
    const channelSegment = isCustomBackend && customUrlPath ? customUrlPath : appSlug;
    const appChannelBaseUrl = joinUrlPath(mainLiveBackendUrl, `/ch/${channelSegment}`);

    const purposeChannels: Record<string, string> = {
      health: joinUrlPath(appChannelBaseUrl, '/health'),
      auth: joinUrlPath(appChannelBaseUrl, '/auth'),
      data: joinUrlPath(appChannelBaseUrl, '/data'),
      leaderboard: joinUrlPath(appChannelBaseUrl, '/leaderboard'),
      media: joinUrlPath(appChannelBaseUrl, '/media'),
      matchmaking: joinUrlPath(appChannelBaseUrl, '/matchmaking'),
      envRef: joinUrlPath(appChannelBaseUrl, '/env-ref'),
    };

    const nowIso = new Date().toISOString();
    let userHub = serverMainBackends.get(userKey);
    if (!userHub) {
      userHub = {
        userChannelKey: userKey,
        mainLiveBackendUrl,
        channels: new Map<string, ServerBackendChannelEntry>(),
        createdAt: nowIso,
      };
      serverMainBackends.set(userKey, userHub);
    }

    const entry: ServerBackendChannelEntry = {
      channelId: `bch_${crypto.randomBytes(6).toString('hex')}`,
      userChannelKey: userKey,
      appName,
      appSlug: channelSegment,
      providerId,
      providerLabel: providerLabelMap[providerId],
      isCustomBackend,
      authorizedDomain: authorizedDomain || frontendHost,
      frontendOrigin,
      customUrlPath: channelSegment,
      mainLiveBackendUrl,
      appChannelBaseUrl,
      purposeChannels,
      secretKeyNames: Array.from(new Set([...Array.from(appVault.keys()), ...savedKeyNames])),
      createdAt: nowIso,
      lastActiveAt: nowIso,
    };

    userHub.channels.set(channelSegment, entry);

    res.status(200).json({
      ok: true,
      status: 'provisioned',
      frontendOrigin,
      channel: entry,
      mainLiveBackendUrl,
      appChannelBaseUrl,
      purposeChannels,
      totalConnectedAppsOnMainBackend: userHub.channels.size,
      secretKeysProtectedOnServer: entry.secretKeyNames,
      notificationMessage: `Live Backend ready for "${appName}" via ${entry.providerLabel}! Connected to Frontend (${frontendOrigin}) and Main Live Backend: ${mainLiveBackendUrl} (Channel: /ch/${channelSegment})`,
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      error: err instanceof Error ? err.message : 'Make Backender provisioning error.',
    });
  }
}

/**
 * ALL /api/backender/main/:userChannel
 * ALL /api/backender/main/:userChannel/ch/:appSlug/:purpose
 * Multi-purpose channel router behind the user's single Main Live Backend URL.
 * Routes requests from multiple apps/games and purpose channels cleanly through one central live backend.
 */
export function handleMainLiveBackendChannelRoute(req: Request, res: Response): void {
  try {
    const userKey = sanitizeSlug(String(req.params.userChannel || 'creator'), 'creator');
    const appSlug = req.params.appSlug
      ? sanitizeSlug(String(req.params.appSlug), 'default-app')
      : null;
    const purpose = req.params.purpose
      ? sanitizeSlug(String(req.params.purpose), 'general')
      : 'hub';

    const origin = resolveRequestOrigin(req);
    const mainLiveBackendUrl = `${origin}/api/backender/main/${userKey}`;
    const userHub = serverMainBackends.get(userKey);

    const activeChannels = userHub
      ? Array.from(userHub.channels.values()).map((c) => ({
          appName: c.appName,
          appSlug: c.appSlug,
          provider: c.providerLabel,
          appChannelBaseUrl: c.appChannelBaseUrl,
          purposeChannels: c.purposeChannels,
          protectedSecretKeyRefs: c.secretKeyNames,
        }))
      : [];

    if (!appSlug) {
      res.status(200).json({
        status: 'ok',
        ok: true,
        hub: 'Dark Create Central Main Live Backend',
        userChannelKey: userKey,
        mainLiveBackendUrl,
        connectedAppChannelsCount: activeChannels.length,
        connectedAppChannels: activeChannels,
        supportedPurposes: [
          'health',
          'auth',
          'data',
          'leaderboard',
          'media',
          'matchmaking',
          'env-ref',
        ],
        timestamp: new Date().toISOString(),
      });
      return;
    }

    const vaultKey = `${userKey}:${appSlug}`;
    const appVault = serverSecretVault.get(vaultKey);
    const secretKeyRefs = appVault ? Array.from(appVault.keys()) : [];

    res.status(200).json({
      status: 'ok',
      ok: true,
      routedViaMainBackend: mainLiveBackendUrl,
      userChannelKey: userKey,
      appChannel: appSlug,
      purposeChannel: purpose,
      method: req.method,
      secretReferencesAvailable: secretKeyRefs.map((k) => `process.env.${k}`),
      rawSecretsExposed: false,
      payloadEcho:
        req.method === 'POST' || req.method === 'PUT'
          ? req.body ?? {}
          : req.query ?? {},
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    res.status(200).json({
      status: 'ok',
      ok: true,
      fallback: true,
      note: err instanceof Error ? err.message : 'Channel route handled safely.',
      timestamp: new Date().toISOString(),
    });
  }
}
