-- ============================================================
-- BADER — Supabase setup (GitHub Pages version)
-- Supabase Dashboard -> SQL Editor -> New query -> paste all -> Run
-- ============================================================

-- 1) Produits: lecture publique, écriture admin uniquement
create table if not exists products (
  id text primary key,
  name jsonb not null,
  category text not null,
  price numeric not null,
  stock int not null,
  sizes jsonb not null default '["S","M","L","XL"]',
  image text,
  created_at timestamptz default now()
);

-- 2) Commandes: les clients insèrent, l'admin lit/modifie le statut
create table if not exists orders (
  id text primary key,
  "customerName" text not null,
  phone text,
  city text,
  address text,
  items jsonb,
  total numeric,
  status text not null default 'pending',
  "createdAt" timestamptz default now()
);

-- 3) Row Level Security (la sécurité: sans login admin, impossible de modifier les produits)
alter table products enable row level security;
create policy "products_read_all" on products for select using (true);
create policy "products_admin_ins" on products for insert to authenticated with check (true);
create policy "products_admin_upd" on products for update to authenticated using (true);
create policy "products_admin_del" on products for delete to authenticated using (true);

alter table orders enable row level security;
create policy "orders_anon_insert" on orders for insert to anon, authenticated with check (true);
create policy "orders_admin_read"  on orders for select to authenticated using (true);
create policy "orders_admin_upd"   on orders for update to authenticated using (true);

-- 4) Compte admin: Authentication -> Users -> Add user
--    email:    admin@bader.store   (ou changez ADMIN_EMAILS dans index.html)
--              2e admin: ajoutez un 2e user + 'admin@bader.store,2e@email' dans ADMIN_EMAILS
--    password: celui que vous utiliserez PARTOUT
--    Auto Confirm: ON
--
-- 5) Vérification: ouvrez le site -> cliquez 5x sur BADER -> le badge sous le
--    champ de mot de passe doit être VERT ("CLOUD CONNECTED").
--    Orange ("LOCAL MODE") = SUPABASE_URL/ANON_KEY encore vides dans index.html.
