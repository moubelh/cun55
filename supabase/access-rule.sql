-- CUN 55: who may open a dossier.
-- Already installed in the live project; kept here so the rule is not lost.
-- Running it again is harmless: it replaces the function with the same one.
--
-- Accepted: the site owner, Google accounts, and accounts created by email
-- once their address has been confirmed through the activation link.
--
-- This file is not a full database setup. It needs the table
-- cun55_private.owner (user_id), which already exists in the live project,
-- and it does not contain the rules that keep each dossier private.
-- In a new project, also check who is allowed to execute the function.

create or replace function public.cun55_can_access()
returns boolean
language sql
stable security definer
set search_path to ''
as $function$
  select (select auth.uid()) is not null and (
    exists (select 1 from cun55_private.owner where user_id = (select auth.uid()))
    or coalesce(((select auth.jwt())->'app_metadata'->>'provider') = 'google', false)
    or exists (
      select 1 from auth.users
      where id = (select auth.uid())
        and raw_app_meta_data->>'provider' = 'email'
        and email_confirmed_at is not null
    )
  );
$function$;
