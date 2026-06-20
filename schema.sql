create extension if not exists "pgcrypto";

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  full_name text not null,
  phone_number text,
  role text not null check (role in ('passenger', 'driver', 'admin')),
  passenger_type text default 'Regular',
  toda text,
  status text not null default 'Active' check (status in ('Active', 'Inactive')),
  license text,
  body_number text,
  tricycle_number text,
  plate_number text,
  license_image_name text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  passenger_id uuid not null references public.profiles(id) on delete cascade,
  driver_id uuid references public.profiles(id) on delete set null,
  pickup_address text not null,
  dropoff_address text not null,
  pickup_lat double precision not null default 0,
  pickup_lng double precision not null default 0,
  dropoff_lat double precision not null default 0,
  dropoff_lng double precision not null default 0,
  distance_km numeric(8,2) not null default 0,
  fare numeric(10,2) not null default 0,
  status text not null default 'pending' check (
    status in ('pending', 'accepted', 'pickedUp', 'droppedOff', 'paymentSent', 'completed', 'cancelled')
  ),
  driver_name text,
  driver_phone text,
  plate_number text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_profiles_role on public.profiles(role);
create unique index if not exists idx_profiles_single_admin
on public.profiles(role)
where role = 'admin';
create index if not exists idx_bookings_passenger on public.bookings(passenger_id);
create index if not exists idx_bookings_driver on public.bookings(driver_id);
create index if not exists idx_bookings_status on public.bookings(status);

create or replace function public.is_active_admin(user_id uuid)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = user_id
      and role = 'admin'
      and status = 'Active'
  );
$$;

create or replace function public.is_active_driver(user_id uuid)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = user_id
      and role = 'driver'
      and status = 'Active'
  );
$$;

alter table public.profiles enable row level security;
alter table public.bookings enable row level security;

drop policy if exists "profiles readable for app users" on public.profiles;
create policy "profiles readable for app users"
on public.profiles for select
using (
  auth.uid() = id
  or public.is_active_admin(auth.uid())
  or public.is_active_driver(auth.uid())
);

drop policy if exists "dashboard can create driver profiles" on public.profiles;
create policy "dashboard can create driver profiles"
on public.profiles for insert
with check (
  auth.uid() = id
  or public.is_active_admin(auth.uid())
);

drop policy if exists "dashboard can update driver profiles" on public.profiles;
create policy "dashboard can update driver profiles"
on public.profiles for update
using (
  auth.uid() = id
  or public.is_active_admin(auth.uid())
)
with check (
  auth.uid() = id
  or public.is_active_admin(auth.uid())
);

drop policy if exists "users insert own profile" on public.profiles;
create policy "users insert own profile"
on public.profiles for insert
with check (auth.uid() = id);

drop policy if exists "users update own profile" on public.profiles;
create policy "users update own profile"
on public.profiles for update
using (auth.uid() = id)
with check (auth.uid() = id);

drop policy if exists "passengers create own bookings" on public.bookings;
create policy "passengers create own bookings"
on public.bookings for insert
with check (auth.uid() = passenger_id);

drop policy if exists "bookings readable for participants and drivers" on public.bookings;
create policy "bookings readable for participants and drivers"
on public.bookings for select
using (
  auth.uid() = passenger_id
  or auth.uid() = driver_id
  or public.is_active_driver(auth.uid())
  or public.is_active_admin(auth.uid())
);

drop policy if exists "participants update bookings" on public.bookings;
create policy "participants update bookings"
on public.bookings for update
using (
  auth.uid() = passenger_id
  or auth.uid() = driver_id
  or public.is_active_driver(auth.uid())
  or public.is_active_admin(auth.uid())
)
with check (
  auth.uid() = passenger_id
  or auth.uid() = driver_id
  or public.is_active_driver(auth.uid())
  or public.is_active_admin(auth.uid())
);

alter publication supabase_realtime add table public.bookings;
