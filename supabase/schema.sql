create table if not exists public.app_state (
  id integer primary key default 1 check (id = 1),
  config jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
insert into public.app_state (id, config) values (1, '{}'::jsonb) on conflict (id) do nothing;

create table if not exists public.customer_links (
  id bigint generated always as identity primary key,
  token_hash text unique not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked boolean not null default false
);
create index if not exists customer_links_token_hash_idx on public.customer_links(token_hash);

create table if not exists public.orders (
  id text primary key,
  payload jsonb not null,
  status text not null default 'new',
  duration integer not null default 0,
  created_at timestamptz not null default now()
);

alter table public.app_state enable row level security;
alter table public.customer_links enable row level security;
alter table public.orders enable row level security;
-- No anon/authenticated policies: all data access goes through the Vercel API using the server-only service role key.
