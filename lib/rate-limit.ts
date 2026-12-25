import crypto from 'node:crypto';
import { isIP } from 'node:net';
import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';

// Rate limit configurations
export const RATE_LIMITS = {
  // Authentication endpoints - strict limits to prevent brute force
  login: { points: 5, duration: 900 },        // 5 attempts per 15 minutes
  signup: { points: 3, duration: 3600 },      // 3 accounts per hour
  verification: { points: 3, duration: 3600 }, // 3 verification emails per hour
  resendVerification: { points: 2, duration: 3600 }, // 2 resends per hour
  passwordReset: { points: 3, duration: 3600 }, // 3 reset requests per hour
  passwordResetComplete: { points: 5, duration: 900 }, // 5 reset attempts per 15 min (brute force protection)
  mobileRequestCodeIp: { points: 10, duration: 900 }, // 10 code requests per 15 min per IP
  mobileRequestCodeEmail: { points: 5, duration: 900 }, // 5 code requests per 15 min per email
  mobileVerifyCode: { points: 10, duration: 900 }, // 10 verify attempts per 15 min per IP
  
  // API endpoints - moderate limits
  generate: { points: 10, duration: 60 },     // 10 AI generations per minute
  schedule: { points: 20, duration: 60 },     // 20 schedule operations per minute
  upload: { points: 20, duration: 60 },       // 20 uploads per minute
  oauth: { points: 30, duration: 60 },
  oauthRegister: { points: 10, duration: 3600 },
  mcp: { points: 60, duration: 60 },
  
  // General API - generous limit
  api: { points: 100, duration: 60 },         // 100 requests per minute
};

// Get client IP from request
function getClientIP(request: NextRequest): string {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) {
    const candidate = forwarded.split(',').at(-1)?.trim() || '';
    if (isIP(candidate)) return candidate;
  }
  const realIP = request.headers.get('x-real-ip');
  if (realIP && isIP(realIP.trim())) {
    return realIP.trim();
  }
  return 'unknown';
}

// Rate limit check result
export interface RateLimitResult {
  allowed: boolean;
  retryAfter?: number;
}

let lastRateLimitCleanup = 0;

export async function checkDistributedRateLimit(
  key: string,
  points: number,
  duration: number
): Promise<RateLimitResult> {
  const now = Date.now();
  const durationMs = duration * 1000;
  const windowStart = new Date(Math.floor(now / durationMs) * durationMs);
  const hashedKey = crypto.createHash('sha256').update(key).digest('hex');
  const rows = await prisma.$queryRaw<Array<{ count: number }>>`
    INSERT INTO "mcp_rate_limits" ("key", "window_start", "count")
    VALUES (${hashedKey}, ${windowStart}, 1)
    ON CONFLICT ("key", "window_start")
    DO UPDATE SET "count" = "mcp_rate_limits"."count" + 1
    RETURNING "count"
  `;
  const count = Number(rows[0]?.count);

  if (now - lastRateLimitCleanup > 60 * 60 * 1000) {
    await prisma.$executeRaw`
      DELETE FROM "mcp_rate_limits"
      WHERE "window_start" < ${new Date(now - 24 * 60 * 60 * 1000)}
    `;
    lastRateLimitCleanup = now;
  }

  if (count <= points) return { allowed: true };
  return {
    allowed: false,
    retryAfter: Math.max(1, Math.ceil((windowStart.getTime() + durationMs - now) / 1000)),
  };
}

export async function checkRateLimit(
  request: NextRequest,
  limitName: keyof typeof RATE_LIMITS
): Promise<RateLimitResult> {
  const config = RATE_LIMITS[limitName];
  return checkDistributedRateLimit(`ip:${getClientIP(request)}:${limitName}`, config.points, config.duration);
}

export async function checkUserRateLimit(
  userId: string,
  operation: string,
  points: number = 100,
  duration: number = 60
): Promise<boolean> {
  return (await checkDistributedRateLimit(`user:${userId}:${operation}`, points, duration)).allowed;
}

export async function checkKeyedRateLimit(
  limitName: keyof typeof RATE_LIMITS,
  identifier: string
): Promise<RateLimitResult> {
  const config = RATE_LIMITS[limitName];
  return checkDistributedRateLimit(
    `key:${limitName}:${identifier.toLowerCase()}`,
    config.points,
    config.duration
  );
}

// Create rate limit response
export function createRateLimitResponse(retryAfter: number): NextResponse {
  return NextResponse.json(
    {
      error: 'Too many requests',
      retryAfter,
      message: `Please try again in ${Math.ceil(retryAfter / 60)} minutes`,
    },
    {
      status: 429,
      headers: {
        'Retry-After': String(retryAfter),
        'X-RateLimit-Limit': String(RATE_LIMITS.api.points),
        'X-RateLimit-Remaining': '0',
        'X-RateLimit-Reset': String(Math.ceil(Date.now() / 1000) + retryAfter),
      },
    }
  );
}

// Middleware helper for rate limiting
export async function rateLimitMiddleware(
  request: NextRequest,
  limitName: keyof typeof RATE_LIMITS
): Promise<NextResponse | null> {
  const result = await checkRateLimit(request, limitName);
  
  if (!result.allowed && result.retryAfter) {
    return createRateLimitResponse(result.retryAfter);
  }
  
  return null;
}

// Higher-order function for API route rate limiting
export function withRateLimit(
  handler: (request: NextRequest) => Promise<NextResponse>,
  limitName: keyof typeof RATE_LIMITS
) {
  return async (request: NextRequest): Promise<NextResponse> => {
    const rateLimitResponse = await rateLimitMiddleware(request, limitName);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }
    return handler(request);
  };
}

