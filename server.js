import crypto from 'node:crypto';
import path from 'node:path';
import express from 'express';
import cors from 'cors';
import { loadConfig, isOriginAllowed } from './src/config.js';
import {
  assertJwtSecret,
  createJwt,
  createRequireAdmin,
  safeTimingEqual,
  verifyPassword,
} from './src/auth.js';
import {
  buildEmailLayout,
  isValidEmail,
  sendAppEmail,
  stripHeaderNewlines,
} from './src/mailer.js';
import { parseMultipartRequest } from './src/multipart.js';
import {
  detectImageMimeFromBuffer,
  ensurePublicBucket,
  getSupabaseClient,
  slugify,
} from './src/supabaseClient.js';

const config = loadConfig();
const requireAdmin = createRequireAdmin(config);

const CAREER_FIELD_ROWS = [
  ['fullName', 'Full Name'],
  ['mobileNumber', 'Mobile Number'],
  ['emailAddress', 'Email Address'],
  ['currentLocation', 'Current Location'],
  ['positionAppliedFor', 'Position Applied For'],
  ['department', 'Department'],
  ['totalExperience', 'Total Experience'],
  ['currentCompany', 'Current / Previous Company'],
  ['currentCtc', 'Current CTC (LPA)'],
  ['expectedCtc', 'Expected CTC (LPA)'],
  ['noticePeriod', 'Notice Period'],
];

const CAREER_REQUIRED_FIELDS = [
  ['fullName', 'Full Name'],
  ['mobileNumber', 'Mobile Number'],
  ['emailAddress', 'Email Address'],
  ['currentLocation', 'Current Location'],
  ['positionAppliedFor', 'Position Applied For'],
  ['department', 'Department'],
  ['totalExperience', 'Total Experience'],
];

const RESUME_MIME_BY_EXT = {
  '.pdf': 'application/pdf',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
};

const CONTACT_ROUTE_CONFIGS = {
  general: {
    label: 'General Enquiry',
    to: 'Admin@northstar.in',
    cc: 'marketing@northstar.in',
    fields: [
      ['name', 'Name'],
      ['mobile', 'Mobile'],
      ['email', 'Email'],
      ['remarks', 'Remarks'],
    ],
  },
  'channel-partner': {
    label: 'Channel Partner Registration',
    to: 'CBO@northstar.in',
    cc: 'marketing@northstar.in',
    fields: [
      ['name', 'Name'],
      ['mobile', 'Mobile'],
      ['email', 'Email'],
      ['rera', 'RERA Reg No.'],
      ['remarks', 'Remark'],
    ],
  },
  'land-owner': {
    label: 'Land Owner / Joint Development',
    to: 'md@northstar.in',
    cc: 'cbo@northstar.in',
    fields: [
      ['name', 'Name'],
      ['mobile', 'Mobile'],
      ['email', 'Email'],
      ['location', 'Location'],
      ['remarks', 'Remark'],
    ],
  },
  vendor: {
    label: 'Vendor / Contractor Enquiry',
    fields: [
      ['enquiryType', 'Vendor / Contractor'],
      ['name', 'Name'],
      ['mobile', 'Mobile'],
      ['email', 'Email'],
      ['remarks', 'Remark'],
    ],
  },
};

const VENDOR_RECIPIENTS = {
  Vendor: 'Procure@northstar.in',
  Contractor: 'Qs@northstar.in',
};

const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

export function createApp(appConfig = config) {
  const app = express();
  const authMiddleware = createRequireAdmin(appConfig);

  app.use(
    cors({
      origin(origin, callback) {
        if (isOriginAllowed(origin, appConfig.allowedOrigins)) {
          return callback(null, true);
        }
        return callback(httpError(403, 'Origin not allowed by CORS.'));
      },
      methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-Auth-Token'],
      maxAge: 86400,
    })
  );

  app.use(express.json({ limit: '1mb' }));

  // ---------------------------------------------------------------------------
  // Health Check
  // ---------------------------------------------------------------------------
  app.get(
    ['/', '/health'],
    asyncHandler(async (_req, res) => {
      const supabase = getSupabaseClient(appConfig);
      const { error } = await supabase.from('categories').select('id').limit(1);
      if (error) {
        console.error('Supabase health check failed:', error);
        throw httpError(500, 'Database connection failed. Check SUPABASE_URL and schema setup.');
      }
      res.json({ ok: true, service: 'northstar-gallery-cms' });
    })
  );

  // ---------------------------------------------------------------------------
  // Admin Auth
  // ---------------------------------------------------------------------------
  app.post(
    '/auth/login',
    asyncHandler(async (req, res) => {
      const email = String(req.body?.email || '').trim().toLowerCase();
      const password = String(req.body?.password || '');

      if (!email || !password) {
        throw httpError(400, 'Email and password are required.');
      }

      const supabase = getSupabaseClient(appConfig);
      const { data: admins, error } = await supabase
        .from('admins')
        .select('id, email, password_hash');

      if (error) {
        console.error('Supabase admins lookup failed:', error);
        throw httpError(500, 'Database error while verifying credentials.');
      }

      const matchedDbAdmin = (admins || []).find(
        (row) => String(row.email || '').trim().toLowerCase() === email
      );

      let verified = false;
      let resolvedEmail = email;

      if (matchedDbAdmin && verifyPassword(password, matchedDbAdmin.password_hash)) {
        verified = true;
        resolvedEmail = String(matchedDbAdmin.email).trim();
      } else if (
        appConfig.adminEmail &&
        safeTimingEqual(appConfig.adminEmail.toLowerCase(), email) &&
        verifyPassword(password, appConfig.adminPasswordHash)
      ) {
        verified = true;
        resolvedEmail = appConfig.adminEmail;
      }

      if (!verified) {
        throw httpError(401, 'Invalid email or password.');
      }

      const secret = assertJwtSecret(appConfig);
      const token = createJwt({ email: resolvedEmail }, secret, appConfig.tokenTtlSeconds);

      res.json({
        token,
        admin: { email: resolvedEmail },
        expiresIn: appConfig.tokenTtlSeconds,
      });
    })
  );

  app.get('/auth/me', authMiddleware, (req, res) => {
    res.json({ admin: { email: req.admin.email } });
  });

  // ---------------------------------------------------------------------------
  // Categories
  // ---------------------------------------------------------------------------
  app.get(
    '/categories',
    asyncHandler(async (_req, res) => {
      const supabase = getSupabaseClient(appConfig);
      const [catRes, itemsRes] = await Promise.all([
        supabase
          .from('categories')
          .select('id, name, slug, sort_order')
          .order('sort_order', { ascending: true })
          .order('id', { ascending: true }),
        supabase.from('gallery_items').select('category_id'),
      ]);

      if (catRes.error || itemsRes.error) {
        console.error('Categories query failed:', catRes.error || itemsRes.error);
        throw httpError(500, 'Failed to load gallery categories.');
      }

      const countsByCat = new Map();
      for (const row of itemsRes.data || []) {
        countsByCat.set(row.category_id, (countsByCat.get(row.category_id) || 0) + 1);
      }

      const categories = (catRes.data || []).map((cat) => ({
        id: Number(cat.id),
        name: cat.name,
        slug: cat.slug,
        sort_order: Number(cat.sort_order),
        item_count: countsByCat.get(cat.id) || 0,
      }));

      res.json({ categories });
    })
  );

  app.post(
    '/categories',
    authMiddleware,
    asyncHandler(async (req, res) => {
      const name = String(req.body?.name || '').trim().toUpperCase();
      if (!name || name.length > 80) {
        throw httpError(400, 'Category name must be between 1 and 80 characters.');
      }

      const slug = slugify(name);
      if (!slug) {
        throw httpError(400, 'Category name must contain letters or numbers.');
      }

      const supabase = getSupabaseClient(appConfig);
      const { data: existing, error: checkErr } = await supabase
        .from('categories')
        .select('id, name, slug');

      if (checkErr) {
        throw httpError(500, 'Failed to check existing categories.');
      }

      const duplicate = (existing || []).find((c) => c.name === name || c.slug === slug);
      if (duplicate) {
        throw httpError(409, `Category '${name}' already exists.`);
      }

      const { data: allOrders } = await supabase
        .from('categories')
        .select('sort_order')
        .order('sort_order', { ascending: false })
        .limit(1);

      const nextOrder = allOrders?.[0] ? Number(allOrders[0].sort_order) + 1 : 1;

      const { data: created, error: insertErr } = await supabase
        .from('categories')
        .insert({ name, slug, sort_order: nextOrder })
        .select('id, name, slug, sort_order')
        .single();

      if (insertErr) {
        console.error('Create category failed:', insertErr);
        throw httpError(500, 'Failed to create category.');
      }

      res.status(201).json({
        category: {
          id: Number(created.id),
          name: created.name,
          slug: created.slug,
          sort_order: Number(created.sort_order),
          item_count: 0,
        },
      });
    })
  );

  app.delete(
    '/categories/:id',
    authMiddleware,
    asyncHandler(async (req, res) => {
      if (!/^\d+$/.test(req.params.id)) {
        throw httpError(404, 'Endpoint not found.');
      }
      const categoryId = Number(req.params.id);
      const supabase = getSupabaseClient(appConfig);

      const { data: linkedItems, error: countErr } = await supabase
        .from('gallery_items')
        .select('id')
        .eq('category_id', categoryId)
        .limit(1);

      if (countErr) {
        throw httpError(500, 'Failed to verify category usage.');
      }
      if ((linkedItems || []).length > 0) {
        throw httpError(409, 'Delete or move images in this category before removing it.');
      }

      const { data: deletedRows, error: delErr } = await supabase
        .from('categories')
        .delete()
        .eq('id', categoryId)
        .select('id');

      if (delErr) {
        throw httpError(500, 'Failed to delete category.');
      }
      if (!deletedRows || deletedRows.length === 0) {
        throw httpError(404, 'Category not found.');
      }

      res.json({ deleted: true, id: categoryId });
    })
  );

  // ---------------------------------------------------------------------------
  // Gallery Items (Supabase Postgres + Storage)
  // ---------------------------------------------------------------------------
  app.get(
    '/gallery',
    asyncHandler(async (req, res) => {
      const supabase = getSupabaseClient(appConfig);
      const categoryFilter = String(req.query?.category || '').trim().toUpperCase();

      let query = supabase
        .from('gallery_items')
        .select(
          'id, category_id, title, type, file_path, public_url, mime_type, file_size, created_at, categories!inner(name, slug)'
        )
        .order('created_at', { ascending: false })
        .order('id', { ascending: false });

      if (categoryFilter && categoryFilter !== 'ALL WORKS') {
        query = query.eq('categories.name', categoryFilter);
      }

      const { data: rows, error } = await query;
      if (error) {
        console.error('Gallery query failed:', error);
        throw httpError(500, 'Failed to fetch gallery items.');
      }

      const items = (rows || []).map((row) => ({
        id: `cms-${row.id}`,
        dbId: Number(row.id),
        categoryId: Number(row.category_id),
        category: row.categories?.name || '',
        title: row.title,
        type: row.type,
        src: row.public_url,
        mimeType: row.mime_type,
        fileSize: Number(row.file_size),
        createdAt: row.created_at,
      }));

      res.json({ items });
    })
  );

  app.post(
    '/gallery',
    authMiddleware,
    asyncHandler(async (req, res) => {
      const maxMb = Math.max(1, Math.round(appConfig.maxUploadBytes / (1024 * 1024)));
      const { fields, file } = await parseMultipartRequest(req, {
        expectedFileField: 'image',
        maxFileSize: appConfig.maxUploadBytes,
        tooLargeMessage: `Image size must be between 1 byte and ${maxMb} MB.`,
      });

      const categoryId = Number(fields.category_id || 0);
      const title = String(fields.title || '').trim();

      if (title.length > 160) {
        throw httpError(400, 'Title must be 160 characters or less.');
      }
      if (!Number.isInteger(categoryId) || categoryId <= 0) {
        throw httpError(400, 'Please select a valid category.');
      }

      const supabase = getSupabaseClient(appConfig);
      const { data: category, error: catErr } = await supabase
        .from('categories')
        .select('id, name')
        .eq('id', categoryId)
        .maybeSingle();

      if (catErr) {
        throw httpError(500, 'Failed to verify category.');
      }
      if (!category) {
        throw httpError(404, 'Selected category does not exist.');
      }

      if (!file || !file.buffer?.length) {
        throw httpError(400, 'Please choose an image file to upload.');
      }

      const detected = detectImageMimeFromBuffer(file.buffer);
      if (!detected) {
        throw httpError(400, 'Only JPG, PNG, and WEBP images are supported.');
      }

      await ensurePublicBucket(supabase, appConfig.supabaseBucket);

      const storagePath = `items/${crypto.randomBytes(16).toString('hex')}.${detected.ext}`;
      const { error: uploadErr } = await supabase.storage
        .from(appConfig.supabaseBucket)
        .upload(storagePath, file.buffer, {
          contentType: detected.mime,
          cacheControl: '31536000',
          upsert: false,
        });

      if (uploadErr) {
        console.error('Supabase storage upload failed:', uploadErr);
        throw httpError(500, 'Failed to save uploaded image to cloud storage.');
      }

      const { data: publicData } = supabase.storage
        .from(appConfig.supabaseBucket)
        .getPublicUrl(storagePath);
      const publicUrl = publicData.publicUrl;

      const { data: inserted, error: insertErr } = await supabase
        .from('gallery_items')
        .insert({
          category_id: categoryId,
          title,
          type: 'image',
          file_path: storagePath,
          public_url: publicUrl,
          mime_type: detected.mime,
          file_size: file.buffer.length,
        })
        .select('id, category_id, title, type, mime_type, file_size')
        .single();

      if (insertErr) {
        await supabase.storage.from(appConfig.supabaseBucket).remove([storagePath]).catch(() => {});
        console.error('Gallery DB insert failed:', insertErr);
        throw httpError(500, 'Failed to save uploaded image metadata.');
      }

      res.status(201).json({
        item: {
          id: `cms-${inserted.id}`,
          dbId: Number(inserted.id),
          categoryId: Number(inserted.category_id),
          category: category.name,
          title: inserted.title,
          type: inserted.type,
          src: publicUrl,
          mimeType: inserted.mime_type,
          fileSize: Number(inserted.file_size),
        },
      });
    })
  );

  app.delete(
    '/gallery/:id',
    authMiddleware,
    asyncHandler(async (req, res) => {
      if (!/^\d+$/.test(req.params.id)) {
        throw httpError(404, 'Endpoint not found.');
      }
      const itemId = Number(req.params.id);
      const supabase = getSupabaseClient(appConfig);

      const { data: item, error: fetchErr } = await supabase
        .from('gallery_items')
        .select('id, file_path')
        .eq('id', itemId)
        .maybeSingle();

      if (fetchErr) {
        throw httpError(500, 'Failed to look up gallery item.');
      }
      if (!item) {
        throw httpError(404, 'Gallery item not found.');
      }

      const { error: delErr } = await supabase.from('gallery_items').delete().eq('id', itemId);
      if (delErr) {
        throw httpError(500, 'Failed to delete gallery item.');
      }

      if (item.file_path) {
        await supabase.storage.from(appConfig.supabaseBucket).remove([item.file_path]).catch(() => {});
      }

      res.json({ deleted: true, id: itemId });
    })
  );

  // ---------------------------------------------------------------------------
  // Email Forms (Brevo HTTPS API)
  // ---------------------------------------------------------------------------
  app.post(
    '/career-apply',
    asyncHandler(async (req, res) => {
      const { fields, file: resume } = await parseMultipartRequest(req, {
        expectedFileField: 'resume',
        maxFileSize: 4 * 1024 * 1024,
        tooLargeMessage: 'Resume file size must be 4 MB or less.',
      });

      for (const [key, label] of CAREER_REQUIRED_FIELDS) {
        if (!fields[key]) {
          throw httpError(400, `${label} is required.`);
        }
      }

      if (!isValidEmail(fields.emailAddress)) {
        throw httpError(400, 'Please provide a valid email address.');
      }

      const consent = String(fields.consent || '').toLowerCase();
      if (!['true', 'on', '1'].includes(consent)) {
        throw httpError(400, 'Recruitment consent is required.');
      }

      if (!resume || !resume.buffer?.length) {
        throw httpError(400, 'Please attach your Resume / CV (PDF, DOC, or DOCX).');
      }

      const safeFilename = path.basename(resume.filename || 'resume');
      const ext = path.extname(safeFilename).toLowerCase();
      if (!RESUME_MIME_BY_EXT[ext]) {
        throw httpError(400, 'Only PDF, DOC, or DOCX resume files are accepted.');
      }

      const rows = CAREER_FIELD_ROWS.map(([key, label]) => [label, fields[key] || '']);
      const content = buildEmailLayout({
        eyebrow: 'Northstar Homes · Careers',
        heading: `New Job Application: ${fields.positionAppliedFor}`,
        rows,
        noteLabel: 'Why Northstar / Candidate Note',
        noteValue: fields.message || '',
        footerNote: `Attached Resume: ${safeFilename}`,
      });

      await sendAppEmail(appConfig, {
        fromName: 'Northstar Homes Careers',
        to: appConfig.careerTo,
        cc: appConfig.careerCc,
        replyToEmail: fields.emailAddress,
        replyToName: fields.fullName,
        subject: `Career Application: ${stripHeaderNewlines(fields.positionAppliedFor)} — ${stripHeaderNewlines(fields.fullName)}`,
        text: content.text,
        html: content.html,
        attachments: [
          {
            filename: safeFilename,
            mime: RESUME_MIME_BY_EXT[ext],
            content: resume.buffer,
          },
        ],
      });

      res.json({ success: true, message: 'Application sent successfully.' });
    })
  );

  app.post(
    '/contact-submit',
    asyncHandler(async (req, res) => {
      const payload = req.body && typeof req.body === 'object' ? req.body : {};
      const type = String(payload.type || '').trim();
      const cfg = CONTACT_ROUTE_CONFIGS[type];

      if (!cfg) {
        throw httpError(400, 'Unsupported enquiry type.');
      }

      for (const [key, fieldLabel] of cfg.fields) {
        if (!String(payload[key] ?? '').trim()) {
          throw httpError(400, `${fieldLabel} is required.`);
        }
      }

      const senderEmail = String(payload.email ?? '').trim();
      if (!isValidEmail(senderEmail)) {
        throw httpError(400, 'Please provide a valid email address.');
      }

      let routingLabel = cfg.label;
      let to = cfg.to || '';
      let cc = cfg.cc || '';

      if (type === 'vendor') {
        const selectedType = String(payload.enquiryType ?? '').trim();
        const vendorTo = VENDOR_RECIPIENTS[selectedType];
        if (!vendorTo) {
          throw httpError(400, 'Please select Vendor or Contractor.');
        }
        routingLabel = `${selectedType} Enquiry`;
        to = vendorTo;
        cc = '';
      }

      const rows = [];
      let remarksLabel = 'Remarks';
      for (const [key, fieldLabel] of cfg.fields) {
        if (key === 'remarks') {
          remarksLabel = fieldLabel;
          continue;
        }
        rows.push([fieldLabel, String(payload[key] ?? '').trim()]);
      }

      const content = buildEmailLayout({
        eyebrow: 'Northstar Homes · Contact Us',
        heading: routingLabel,
        rows,
        noteLabel: remarksLabel,
        noteValue: String(payload.remarks ?? '').trim(),
      });

      const senderName = String(payload.name ?? '').trim();
      await sendAppEmail(appConfig, {
        fromName: 'Northstar Homes Enquiries',
        to,
        cc,
        replyToEmail: senderEmail,
        replyToName: senderName,
        subject: `${routingLabel}: ${stripHeaderNewlines(senderName)}`,
        text: content.text,
        html: content.html,
      });

      res.json({ success: true, message: 'Enquiry sent successfully.' });
    })
  );

  app.post(
    '/project-enquiry',
    asyncHandler(async (req, res) => {
      if (!appConfig.projectEnquiryTo || !isValidEmail(appConfig.projectEnquiryTo)) {
        throw httpError(501, 'PROJECT_ENQUIRY_TO is not configured on the backend.');
      }

      const payload = req.body && typeof req.body === 'object' ? req.body : {};
      const name = String(payload.name ?? '').trim();
      const mobile = String(payload.mobile ?? '').trim();
      const email = String(payload.email ?? '').trim();
      const message = String(payload.message ?? '').trim();
      const projectTitle = String(payload.projectTitle ?? 'Northstar Project').trim();
      const projectLocation = String(payload.projectLocation ?? '').trim();

      if (!name || !mobile) {
        throw httpError(400, 'Name and Mobile are required.');
      }
      if (email && !isValidEmail(email)) {
        throw httpError(400, 'Please provide a valid email address.');
      }

      const content = buildEmailLayout({
        eyebrow: 'Northstar Homes · Project Enquiry',
        heading: `Project Enquiry: ${projectTitle}`,
        rows: [
          ['Project', projectTitle],
          ['Location', projectLocation],
          ['Name', name],
          ['Mobile', mobile],
          ['Email', email],
        ],
        noteLabel: 'Message',
        noteValue: message,
      });

      await sendAppEmail(appConfig, {
        fromName: 'Northstar Homes Enquiries',
        to: appConfig.projectEnquiryTo,
        cc: appConfig.projectEnquiryCc,
        replyToEmail: email,
        replyToName: name,
        subject: `Project Enquiry (${stripHeaderNewlines(projectTitle)}): ${stripHeaderNewlines(name)}`,
        text: content.text,
        html: content.html,
      });

      res.json({ success: true, message: 'Project enquiry sent successfully.' });
    })
  );

  // 404 fallback
  app.use((_req, res) => {
    res.status(404).json({ error: 'Endpoint not found.' });
  });

  // Global error handler
  app.use((err, _req, res, _next) => {
    const status = err?.statusCode || (err?.type === 'entity.parse.failed' ? 400 : 500);
    const message =
      err?.type === 'entity.parse.failed'
        ? 'Invalid JSON request body.'
        : err?.message || 'Internal server error.';
    if (status >= 500) {
      console.error('Unhandled backend error:', err);
    }
    res.status(status).json({ error: message });
  });

  return app;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))) {
  const app = createApp(config);
  app.listen(config.port, '0.0.0.0', () => {
    console.log(`Northstar backend listening on port ${config.port}`);
  });
}
