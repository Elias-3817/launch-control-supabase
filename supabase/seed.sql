-- seed.sql
-- Seeds 2 deterministic test users (for local dev & RLS tests) and 4 core space agencies.

-- 1. Core space agencies (using real Launch Library 2 agency IDs)
insert into public.agencies (external_agency_id, name, abbrev, agency_type, country_code)
values
  (121, 'SpaceX', 'SpX', 'Commercial', 'USA'),
  (44,  'National Aeronautics and Space Administration', 'NASA', 'Government', 'USA'),
  (147, 'Rocket Lab', 'RL', 'Commercial', 'USA'),
  (27,  'European Space Agency', 'ESA', 'Multinational', 'EUR')
on conflict (external_agency_id) do update
set
  name = excluded.name,
  abbrev = excluded.abbrev,
  agency_type = excluded.agency_type,
  country_code = excluded.country_code;

-- 2. Two deterministic Supabase Auth users (Alice & Bob) for local dev & RLS isolation tests.
--    Inserting into auth.users triggers public.handle_new_user() to populate public.profiles.
insert into auth.users (
  instance_id,
  id,
  aud,
  role,
  email,
  encrypted_password,
  email_confirmed_at,
  raw_app_meta_data,
  raw_user_meta_data,
  created_at,
  updated_at
)
values
  (
    '00000000-0000-0000-0000-000000000000',
    '11111111-1111-4111-8111-111111111111',
    'authenticated',
    'authenticated',
    'alice@example.test',
    '$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234',
    now(),
    '{"provider":"email","providers":["email"]}'::jsonb,
    '{"display_name":"Alice K."}'::jsonb,
    now(),
    now()
  ),
  (
    '00000000-0000-0000-0000-000000000000',
    '22222222-2222-4222-8222-222222222222',
    'authenticated',
    'authenticated',
    'bob@example.test',
    '$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234',
    now(),
    '{"provider":"email","providers":["email"]}'::jsonb,
    '{"display_name":"Bob M."}'::jsonb,
    now(),
    now()
  )
on conflict (id) do nothing;

-- Enrich seeded profiles with timezone
update public.profiles
set timezone = 'Africa/Nairobi'
where id = '11111111-1111-4111-8111-111111111111';

update public.profiles
set timezone = 'Europe/Paris'
where id = '22222222-2222-4222-8222-222222222222';
