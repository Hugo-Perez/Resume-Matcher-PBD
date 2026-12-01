/**
 * Reads the backend's per-install API token. Server-side only: the token must
 * never reach the browser. The Next.js proxy adds it to proxied API requests;
 * server-rendered pages (print/PDF) add it to their direct backend fetches.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';

const DEFAULT_TOKEN_PATHS = [
  // Local dev: apps/frontend -> apps/backend/data.
  path.resolve(process.cwd(), '..', 'backend', 'data', '.api_token'),
  // Started from the repository root.
  path.resolve(process.cwd(), 'apps', 'backend', 'data', '.api_token'),
];

let cachedToken: string | null = null;

export function getBackendApiToken(): string | null {
  const envToken = process.env.API_TOKEN?.trim();
  if (envToken) {
    return envToken;
  }
  if (cachedToken) {
    return cachedToken;
  }

  const tokenFile = process.env.API_TOKEN_FILE?.trim();
  const candidates = tokenFile ? [path.resolve(tokenFile)] : DEFAULT_TOKEN_PATHS;
  for (const candidate of candidates) {
    try {
      const token = readFileSync(candidate, 'utf8').trim();
      if (token) {
        cachedToken = token;
        return token;
      }
    } catch {
      // Backend not started yet, or this candidate is not the data directory.
    }
  }
  return null;
}

export function backendApiHeaders(): Record<string, string> {
  const token = getBackendApiToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}
