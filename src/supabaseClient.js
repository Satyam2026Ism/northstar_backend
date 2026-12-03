import { createClient } from '@supabase/supabase-js';

let cachedClient = null;
let bucketEnsured = false;

export function getSupabaseClient(config) {
  if (cachedClient) return cachedClient;
  if (!config.supabaseUrl || !config.supabaseServiceRoleKey) {
    const err = new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured.');
    err.statusCode = 500;
    throw err;
  }

  cachedClient = createClient(config.supabaseUrl, config.supabaseServiceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  return cachedClient;
}

export async function ensurePublicBucket(supabase, bucketName) {
  if (bucketEnsured) return;

  const { error: getErr } = await supabase.storage.getBucket(bucketName);
  if (!getErr) {
    bucketEnsured = true;
    return;
  }

  const { error: createErr } = await supabase.storage.createBucket(bucketName, {
    public: true,
    allowedMimeTypes: ['image/jpeg', 'image/png', 'image/webp'],
  });

  if (createErr && !String(createErr.message || '').toLowerCase().includes('already exists')) {
    console.error('Supabase storage bucket check/create failed:', createErr);
    const err = new Error('Failed to initialize Supabase gallery storage bucket.');
    err.statusCode = 500;
    throw err;
  }

  bucketEnsured = true;
}

/**
 * Verifies real image format via magic bytes instead of trusting filename/MIME.
 */
export function detectImageMimeFromBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mime: 'image/jpeg', ext: 'jpg' };
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { mime: 'image/png', ext: 'png' };
  }

  // WEBP: RIFF....WEBP
  if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') {
    return { mime: 'image/webp', ext: 'webp' };
  }

  return null;
}

export function slugify(name) {
  return String(name || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}
