-- CUN55: account log, admin account, dossier deletion and account deletion.
-- Run once in the Supabase dashboard: SQL Editor > New query > paste > Run.
-- Safe to run again. Then make your own account admin with step 4 below.

-- 1. Log of account creation and deletion.
--    Row level security is on with no policy: the site cannot read or write it.
--    Read it in the dashboard (Table Editor > cun55_account_log).
create table if not exists public.cun55_account_log (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  email text,
  provider text,
  event text not null check (event in ('created', 'deleted')),
  at timestamptz not null default now()
);
alter table public.cun55_account_log enable row level security;
revoke all on public.cun55_account_log from anon, authenticated;

create or replace function public.cun55_log_account() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'INSERT' then
    insert into public.cun55_account_log (user_id, email, provider, event)
    values (new.id, new.email, new.raw_app_meta_data ->> 'provider', 'created');
    return new;
  end if;
  insert into public.cun55_account_log (user_id, email, provider, event)
  values (old.id, old.email, old.raw_app_meta_data ->> 'provider', 'deleted');
  return old;
end $$;
revoke execute on function public.cun55_log_account() from public, anon, authenticated;

-- Fires for every account, also ones created or deleted from the dashboard.
drop trigger if exists cun55_account_created on auth.users;
create trigger cun55_account_created after insert on auth.users
  for each row execute function public.cun55_log_account();
drop trigger if exists cun55_account_deleted on auth.users;
create trigger cun55_account_deleted after delete on auth.users
  for each row execute function public.cun55_log_account();

-- Existing accounts: log their creation once, with their real creation date.
insert into public.cun55_account_log (user_id, email, provider, event, at)
select u.id, u.email, u.raw_app_meta_data ->> 'provider', 'created', u.created_at
from auth.users u
where not exists (
  select 1 from public.cun55_account_log l where l.user_id = u.id and l.event = 'created'
);

-- 2. Admin accounts: they can never be deleted, neither from the site nor from the dashboard.
--    To remove an admin on purpose, first delete its row from cun55_admins.
create table if not exists public.cun55_admins (
  user_id uuid primary key references auth.users (id),
  added_at timestamptz not null default now()
);
alter table public.cun55_admins enable row level security;
revoke all on public.cun55_admins from anon, authenticated;

create or replace function public.cun55_protect_admin() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if exists (select 1 from public.cun55_admins where user_id = old.id) then
    raise exception 'Admin account cannot be deleted';
  end if;
  return old;
end $$;
revoke execute on function public.cun55_protect_admin() from public, anon, authenticated;
drop trigger if exists cun55_protect_admin on auth.users;
create trigger cun55_protect_admin before delete on auth.users
  for each row execute function public.cun55_protect_admin();

-- Lets the site hide "Supprimer le compte" for an admin.
create or replace function public.cun55_is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.cun55_admins where user_id = auth.uid());
$$;
revoke execute on function public.cun55_is_admin() from public, anon;
grant execute on function public.cun55_is_admin() to authenticated;

-- 3. Delete my dossier (all entries). The site removes the files from Storage itself,
--    because Supabase refuses direct deletes in the storage tables.
create or replace function public.cun55_delete_dossier() returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Not signed in'; end if;
  delete from public.cun55_dossier where owner_id = auth.uid();
end $$;
revoke execute on function public.cun55_delete_dossier() from public, anon;
grant execute on function public.cun55_delete_dossier() to authenticated;

-- 3b. Delete my account: dossier row and sign-in account. Refused while files remain,
--    so no file is left behind without an owner.
create or replace function public.cun55_delete_account() returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Not signed in'; end if;
  if exists (select 1 from public.cun55_admins where user_id = auth.uid()) then
    raise exception 'Admin account cannot be deleted';
  end if;
  if exists (
    select 1 from storage.objects
    where bucket_id = 'cun55-documents' and (storage.foldername(name))[1] = auth.uid()::text
  ) then
    raise exception 'Files remain in storage';
  end if;
  delete from public.cun55_dossier where owner_id = auth.uid();
  delete from auth.users where id = auth.uid();
end $$;
revoke execute on function public.cun55_delete_account() from public, anon;
grant execute on function public.cun55_delete_account() to authenticated;

-- 4. Make an account admin. Sign in on the site once with that account, then run
--    this line ALONE, with the real email address in place of the example:
--
--    insert into public.cun55_admins (user_id) select id from auth.users where email = 'admin@example.com' on conflict do nothing;
--
--    Check: select u.email, a.added_at from public.cun55_admins a join auth.users u on u.id = a.user_id;
