-- Run this once in Supabase Dashboard -> SQL Editor -> New Query

CREATE TABLE IF NOT EXISTS public.admins (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.categories (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  slug TEXT NOT NULL UNIQUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.gallery_items (
  id BIGSERIAL PRIMARY KEY,
  category_id BIGINT NOT NULL REFERENCES public.categories(id) ON DELETE RESTRICT,
  title TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT 'image',
  file_path TEXT NOT NULL,
  public_url TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_gallery_items_category_created
  ON public.gallery_items (category_id, created_at DESC, id DESC);

-- Enable Row Level Security so public anon key cannot access/modify CMS tables directly.
-- The Render backend connects strictly with SUPABASE_SERVICE_ROLE_KEY.
ALTER TABLE public.admins ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gallery_items ENABLE ROW LEVEL SECURITY;

-- Default gallery categories matching the frontend gallery filter tabs
INSERT INTO public.categories (name, slug, sort_order) VALUES
  ('VILLAS', 'villas', 1),
  ('HIGHRISE', 'highrise', 2),
  ('TOWNSHIP', 'township', 3),
  ('COMMERCIAL', 'commercial', 4),
  ('INTERIORS', 'interiors', 5),
  ('AMENITIES', 'amenities', 6)
ON CONFLICT (name) DO NOTHING;
