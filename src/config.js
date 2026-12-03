import 'dotenv/config';

const DEFAULT_ALLOWED_ORIGINS = [
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  'https://*.netlify.app',
];

function parseList(raw, fallback) {
  const source = String(raw || '').trim();
  if (!source) return fallback;
  return source
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function isOriginAllowed(origin, patterns) {
  if (!origin) return true;
  if (patterns.includes('*')) return true;

  for (const pattern of patterns) {
    if (pattern === origin) return true;
    if (pattern.includes('*.')) {
      const regexBody = escapeRegex(pattern).replace(/\\\*\\\./g, '([a-z0-9-]+\\.)+');
      if (new RegExp(`^${regexBody}$`, 'i').test(origin)) {
        return true;
      }
    }
  }
  return false;
}

export function loadConfig() {
  const maxUploadBytes = Number(process.env.MAX_UPLOAD_BYTES || 10 * 1024 * 1024);
  const tokenTtlSeconds = Number(process.env.TOKEN_TTL_SECONDS || 60 * 60 * 12);

  return {
    port: Number(process.env.PORT || 4000),
    supabaseUrl: (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, ''),
    supabaseServiceRoleKey: (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim(),
    supabaseBucket: (process.env.SUPABASE_BUCKET || 'gallery-images').trim(),
    jwtSecret: (process.env.JWT_SECRET || '').trim(),
    tokenTtlSeconds: Number.isFinite(tokenTtlSeconds) && tokenTtlSeconds > 0 ? tokenTtlSeconds : 43200,
    adminEmail: (process.env.ADMIN_EMAIL || '').trim(),
    adminPasswordHash: (process.env.ADMIN_PASSWORD_HASH || '').trim(),
    allowedOrigins: parseList(process.env.ALLOWED_ORIGINS, DEFAULT_ALLOWED_ORIGINS),
    maxUploadBytes: Number.isFinite(maxUploadBytes) && maxUploadBytes > 0 ? maxUploadBytes : 10 * 1024 * 1024,
    brevoApiKey: (process.env.BREVO_API_KEY || '').trim(),
    mailFromEmail: (process.env.MAIL_FROM_EMAIL || '').trim(),
    mailFromName: (process.env.MAIL_FROM_NAME || 'Northstar Homes').trim() || 'Northstar Homes',
    careerTo: (process.env.CAREER_TO || 'career@northstar.in').trim(),
    careerCc: process.env.CAREER_CC !== undefined ? process.env.CAREER_CC.trim() : 'hr@northstar.in',
    projectEnquiryTo: (process.env.PROJECT_ENQUIRY_TO || '').trim(),
    projectEnquiryCc: (process.env.PROJECT_ENQUIRY_CC || '').trim(),
    testOverrideTo: (process.env.TEST_OVERRIDE_TO || '').trim(),
  };
}
