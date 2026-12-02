# BADER — Boutique de Vêtements / Clothing Store

## ⚠️ UN SEUL SITE QUI CONTRÔLE TOUT (multi-appareils)

**Problème:** la version statique `index.html` stocke tout dans le `localStorage` du navigateur.
- Mot de passe changé sur le PC → reste sur ce PC (les autres navigateurs ne le voient pas)
- Produits ajoutés → visibles uniquement dans ce navigateur
- Téléphone (fichier ouvert tel quel) → données vides, rien ne s'affiche

**Solution: la version serveur = la source unique.** Tous les appareils (PC, téléphone, tablette) ouvrent la **même URL** et voient le même site: mêmes produits, même mot de passe, mêmes commandes.

### Utilisation locale (même Wi-Fi)
1. Sur le PC: double-cliquez sur `start.bat` (ou `node bader-server.js`)
2. La console affiche: `Same Wi-Fi? Open on your phone: http://192.168.x.x:3000`
3. Sur le téléphone (même Wi-Fi): ouvrez cette URL → Menu navigateur → **Ajouter à l'écran d'accueil**
4. Autorisez Node.js dans le pare-feu Windows si la page ne charge pas depuis le téléphone
5. ⚠️ Le PC doit rester allumé (et le serveur ouvert) pour que le site reste accessible

### Utilisation mondiale (24/7, sans allumer le PC)
Déployez `bader-server.js` sur un hébergement Node (Render, Railway, Fly.io, un VPS...):
- **Render**: New Web Service → connecter le dépôt → Start Command: `node bader-server.js`
  → Variables d'env: `NODE_ENV=production`, `ADMIN_PASSWORD=...`, `JWT_SECRET=...`
  - ⚠️ Disque éphémère: `bader-data.json` est réinitialisé à chaque redéploiement → sauvegardez-le (ou prenez un disque persistant payant)
- Ensuite: ouvrez l'URL publique partout (PC + téléphone), même site partout.

**Règle d'or:** n'utilisez JAMAIS `index.html` (statique) pour l'admin en production — c'est elle qui crée ce problème de synchronisation. Le fichier statique reste utile pour une démo hors ligne.

## 🔄 GITHUB PAGES + SUPABASE (site unique, données cloud)

GitHub Pages ne peut PAS exécuter Node.js. Solution: garder Pages (hébergement gratuit) + **Supabase** (base de données + auth gratuites) → **un site, tous les appareils synchronisés**.

### Étape 1 — Créer le projet Supabase (gratuit)
1. https://supabase.com → **New project** (plan Free)
2. Onglet **SQL Editor** → **New query** → collez ce SQL → **Run**:

```sql
-- Produits: lecture publique, écriture admin uniquement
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

-- Commandes: les clients insèrent, l'admin lit/modifie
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

-- Sécurité (RLS): personne ne peut écrire les produits sans login admin
alter table products enable row level security;
create policy "products_read_all" on products for select using (true);
create policy "products_admin_ins" on products for insert to authenticated with check (true);
create policy "products_admin_upd" on products for update to authenticated using (true);
create policy "products_admin_del" on products for delete to authenticated using (true);

alter table orders enable row level security;
create policy "orders_anon_insert" on orders for insert to anon, authenticated with check (true);
create policy "orders_admin_read"  on orders for select to authenticated using (true);
create policy "orders_admin_upd"   on orders for update to authenticated using (true);
```

### Étape 2 — Créer le compte admin (1 seul mot de passe pour tous les appareils)
1. **Authentication → Users → Add user** (ou **Sign In / Sign Up** → invite)
2. Email: `admin@bader.store` (ou changez `ADMIN_EMAILS` dans index.html)
3. Mot de passe: celui que vous utiliserez **partout** → **Auto Confirm: ON**
4. **2e admin?** Add user un 2e email dans Supabase, puis ajoutez-le dans la liste:
```js
const ADMIN_EMAILS = 'admin@bader.store,second-admin@bader.store';
```

### Étape 3 — Brancher le site
1. **Project Settings → API** (Data API): copiez **Project URL** + **anon public** key
2. Ouvrez `boutique-bader/index.html`, tout en haut du `<script>`, collez:

```js
const SUPABASE_URL = 'https://VOTRE-PROJET.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOi...';   // clé "anon public"
```

3. Poussez sur GitHub → activez **Pages** → ouvrez l'URL depuis PC **et** téléphone
4. Cliquez 5× sur **BADER** → connectez-vous → **1re connexion**: vos produits locaux sont envoyés au cloud automatiquement (seed)

### Étape 4 — Résultat
- ✅ Mot de passe admin = le même partout (changé → valide partout)
- ✅ Produits ajoutés/édités/supprimés → visibles partout
- ✅ Commandes → visibles dans le dashboard depuis tous les appareils
- ✅ Hors ligne / config vide → repli localStorage (comme avant)

### Trade-offs Supabase (à connaître)
- La clé `anon` est **publique** par conception (c'est normal) — la sécurité est dans les politiques RLS ci-dessus: seul l'admin connecté peut modifier les produits
- **Stock**: en mode cloud, le stock est géré par l'admin (la caisse ne décrémente que le cache local) — la version serveur `bader-server.js` gère le stock correctement
- Commandes en écriture ouverte → possible spam → surveillez le dashboard (ou passez en version serveur)
- Les images sont en base64 dans la table (max ~2MB après resize) — OK pour un petit catalogue

## 2 versions incluses

### 1. Version Statique (ouvrir directement)
- Fichier: `index.html`
- Double-cliquez dessus → s'ouvre dans le navigateur.
- Fonctionne 100% hors ligne (localStorage).
- Admin: cliquez 5 fois sur "BADER" → mot de passe `Bader@Admin2026!`

### 2. Version Serveur (Node.js, professionnelle)
- Fichier: `bader-server.js`
- Nécessite Node.js (https://nodejs.org)
- Commandes:
  ```
  node bader-server.js
  ```
- Puis ouvrir: http://localhost:3000
- Admin: cliquez 5 fois sur "BADER" → mot de passe `Bader@Admin2026!`
- Backend sécurisé: scrypt, JWT HttpOnly cookies, rate limiting, CSP, upload d'images, changement de mot de passe, etc.

## Nouveautés sécurité & admin
- 🔒 **Changement de mot de passe** Admin (bouton "🔑 Change Password" dans le dashboard)
- 📷 **Upload d'images via galerie** (bouton "Choose Image" → sélection fichier, resize auto, max 3MB) — plus besoin d'URL
- 🛡️ Rate limiting (login: 5 tentatives/15min, change password: 5/15min, API: 120/min)
- 🛡️ Validation des images (magic bytes, taille max)
- 🛡️ Protection CSRF (vérification Origin), headers de sécurité (CSP, X-Frame-Options, etc.)
- 🛡️ Session timeout (30 min d'inactivité) — version statique
- 🛡️ JWT expiré après 4h — version serveur
- 🖼️ Images stockées dans `/uploads/` (serveur) ou base64 (statique)

## Fonctionnalités
- 3 langues: EN / FR / AR (RTL automatique)
- Dark Mode
- Animation 3D (Three.js) + effet 3D tilt sur les cartes
- Curseur personnalisé (cercle qui suit la souris)
- Panier + Checkout (paiement à la livraison)
- Dashboard Admin: ajouter/supprimer produits (avec image), gérer les commandes (statut)
- Responsive: téléphone, tablette, PC, TV (jusqu'à 4K)

## Changer le mot de passe Admin
- Version statique: via le dashboard (bouton Change Password)
- Version serveur: via le dashboard (bouton Change Password) — stocké hashé (scrypt) dans bader-data.json

## Dossiers générés (serveur)
- `bader-data.json` — base de données (produits + commandes + settings)
- `uploads/` — images uploadées
- `logs/` — journal de sécurité (JSONL, 1 fichier/jour, max 1MB)

## Sécurité (vue d'ensemble)
- **Mots de passe**: scrypt + salt aléatoire, comparaison `timingSafeEqual` (anti timing attack)
- **Session admin**: cookie `HttpOnly; SameSite=Strict; Secure` + token HMAC-SHA256 signé, expiration 4h
- **Invalidation globale**: changer le mot de passe invalide toutes les sessions ouvertes (`sessionVersion`)
- **Rate limiting**: login 5/15min par IP, changement mdp 5/15min, API 120/min, buckets nettoyés (anti memory exhaustion)
- **CSRF**: vérification `Origin/Referer` sur toutes les routes qui modifient des données + `SameSite=Strict`
- **XSS**: sortie encodée (`escapeHTML`/`textContent`), CSP stricte (`script-src` limité à self + three.js CDN, `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'none'`)
- **Injection**: validation stricte de tous les champs (types, longueurs, enums), pas de SQL/NoSQL (fichier JSON), IDs vérifiés par regex (`p\d+`, `ORD-\d+`) — pas d'IDOR
- **Uploads**: magic bytes (PNG/JPEG/WebP/GIF), max 3MB, nom de fichier généré aléatoirement, servi depuis `/uploads/` uniquement (`path.basename` anti path traversal)
- **Erreurs**: messages génériques côté client (jamais de stack trace), détails dans `logs/`
- **Audit**: `login_success`, `login_failed`, `login_rate_limited`, `password_changed`, `product_created/updated/deleted`, `order_created`, `order_status_changed`, `unhandled_*`
- **Headers**: CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, HSTS (si `NODE_ENV=production`), `Cache-Control: no-store` sur l'API

## Déploiement — étapes à ne pas oublier
1. `set NODE_ENV=production` (active HSTS + `Secure` sur les cookies)
2. Définir `ADMIN_PASSWORD` (fort, 12+ caractères) et `JWT_SECRET` (aléatoire, 32+ caractères) en variables d'environnement
3. Servir en **HTTPS** derrière un reverse proxy (nginx/Caddy) — TLS n'est pas géré par Node
4. Changer le mot de passe admin dès la première connexion (dashboard → 🔑)
5. Vérifier `logs/security-*.log` régulièrement (brute force, commandes suspectes)
6. Sauvegarder `bader-data.json` + `uploads/` quotidiennement

### Trade-offs connus
- Version **statique** (`index.html`): mot de passe admin stocké en clair dans localStorage — acceptable pour usage personnel/local, **pas** pour la production. Utiliser la version serveur en ligne.
- CSP autorise `https:` pour les images (nécessaire pour Unsplash) et le CDN three.js — restreindre davantage si les images sont toutes locales.
- `unsafe-inline` pour les styles (besoin des styles inline du frontend) — inévitable sans refonte CSS.
- Rate limiting en mémoire: redémarre à zéro au reboot, suffisant pour une boutique seule; passer sur un proxy (nginx `limit_req`) pour du multi-serveur.
