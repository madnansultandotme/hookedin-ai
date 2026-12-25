import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

// SECURITY: JWT_SECRET must be set - no fallback allowed
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error('FATAL: JWT_SECRET environment variable is not set. Application cannot start without a secure JWT secret.');
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 10);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export function generateToken(userId: string): string {
  return jwt.sign({ userId }, JWT_SECRET!, { expiresIn: '7d' });
}

export function generateMobileAccessToken(userId: string, sessionId: string): string {
  return jwt.sign({ userId, sessionId, typ: 'mobile_access' }, JWT_SECRET!, { expiresIn: '15m' });
}

export function verifyToken(token: string): { userId: string; sessionId?: string; typ?: string } | null {
  try {
    const payload = jwt.verify(token, JWT_SECRET!) as jwt.JwtPayload & {
      userId?: string;
      sessionId?: string;
      typ?: string;
    };
    const allowedClaims = new Set(['userId', 'sessionId', 'typ', 'iat', 'exp']);
    if (
      typeof payload.userId !== 'string' ||
      Object.keys(payload).some((claim) => !allowedClaims.has(claim))
    ) {
      return null;
    }
    if (payload.typ !== undefined || payload.sessionId !== undefined) {
      if (
        payload.typ !== 'mobile_access' ||
        typeof payload.sessionId !== 'string' ||
        payload.sessionId.length === 0
      ) {
        return null;
      }
      return { userId: payload.userId, sessionId: payload.sessionId, typ: payload.typ };
    }
    return { userId: payload.userId };
  } catch {
    return null;
  }
}

