# Northstar Homes — Backend API (Render + Supabase + Brevo)

This backend powers:
- **Gallery CMS** (`#admin` login, category management, image uploads, and live `#gallery` feed backed by **Supabase Postgres + Storage**)
- **Website Email Forms** (`POST /career-apply` with resume attachment, `POST /contact-submit`, and optional `POST /project-enquiry` delivered via **Brevo HTTPS API**)

*(Legacy GoDaddy PHP + MySQL files remain in `api/` / `schema.sql` for reference; `api/config.php` is gitignored.)*

---

## Setup & Deployment (Supabase → GitHub → Render → Netlify)

### 1. Create Supabase Project & Run Schema
1. Create a free project at **Supabase** (`https://supabase.com`).
2. Open **SQL Editor → New Query**, paste **`supabase-schema.sql`**, and click **Run**.
3. Open **Project Settings → API** and copy:
   - **Project URL** $\rightarrow$ `SUPABASE_URL`
   - **`service_role` secret key** $\rightarrow$ `SUPABASE_SERVICE_ROLE_KEY` *(never expose this in frontend code!)*
   *(The storage bucket `gallery-images` is created automatically on first image upload.)*

### 2. Generate Admin Password Hash & JWT Secret
```bash
node scripts/hash-password.mjs "YourStrongAdminPassword"
```

### 3. Deploy Backend on Render (`northstar_backend`)
1. Push this repo to GitHub (`northstar_backend`).
2. In **Render Dashboard → New + → Web Service**, connect `northstar_backend`.
   - **Runtime:** `Node`
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
3. Add **Environment Variables** (see `.env.example`):
   - `SUPABASE_URL`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SUPABASE_BUCKET=gallery-images`
   - `ADMIN_EMAIL=admin@northstarhomes.in`
   - `ADMIN_PASSWORD_HASH=...` *(from step 2)*
   - `JWT_SECRET=...` *(from step 2)*
   - `ALLOWED_ORIGINS=http://localhost:5173,http://127.0.0.1:5173,https://*.netlify.app`
   - `BREVO_API_KEY=...`
   - `MAIL_FROM_EMAIL=...` *(your verified Brevo sender)*
   - `MAIL_FROM_NAME=Northstar Homes`
   - `TEST_OVERRIDE_TO=...` *(optional during testing; leave empty in production)*
4. Once deployed, test `https://your-render-service.onrender.com/health` — it should return `{"ok":true,"service":"northstar-gallery-cms"}`.

### 4. Connect Frontend on Netlify (`northstar_frontend`)
In **Netlify → Site configuration → Environment variables**, set:
```text
VITE_GALLERY_API_URL=https://your-render-service.onrender.com
```
Trigger a deploy and test `#gallery`, `#admin`, `#careers`, `#contact`, and `#project/allura`.
