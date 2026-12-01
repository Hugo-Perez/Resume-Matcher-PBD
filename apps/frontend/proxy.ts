/**
 * Next.js proxy for the backend API.
 *
 * Injects the per-install bearer token server-side so it never reaches the
 * browser, then forwards the request to the FastAPI backend. This replaces the
 * `/api/:path*` rewrite in next.config.ts.
 */

import { NextResponse, type NextRequest } from 'next/server';

import { getBackendApiToken } from '@/lib/api/backend-token';

const BACKEND_ORIGIN = (process.env.BACKEND_ORIGIN || 'http://127.0.0.1:8000').replace(/\/+$/, '');

export function proxy(request: NextRequest): NextResponse {
  const token = getBackendApiToken();
  if (!token) {
    return NextResponse.json(
      {
        detail:
          'Backend API token is unavailable. Start the backend to create it, or set API_TOKEN/API_TOKEN_FILE.',
      },
      { status: 503 }
    );
  }

  const destination = new URL(
    `${request.nextUrl.pathname}${request.nextUrl.search}`,
    BACKEND_ORIGIN
  );
  const headers = new Headers(request.headers);
  headers.set('authorization', `Bearer ${token}`);
  return NextResponse.rewrite(destination, { request: { headers } });
}

export const config = {
  matcher: '/api/:path*',
};
