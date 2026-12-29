-- Shared database for the billing portal.
-- Supabase dashboard > SQL Editor > New query > paste all of this > Run.
-- Safe to run again: it never deletes records.

create table if not exists public.members (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null, email text,
  role text not null default 'staff' check (role in ('admin','staff','viewer')),
  active boolean not null default false,
  last_login timestamptz, last_seen timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists public.docs (
  path text primary key, col text not null, data jsonb not null,
  created_by text, created_at timestamptz not null default now(),
  updated_by text, updated_at timestamptz, edits int not null default 0,
  check (split_part(path,'/',1) = col)
);
-- the same number cannot be used twice in one company
create unique index if not exists docs_number on public.docs (col, coalesce(data->>'co','main'), (data->>'no')) where data->>'no' is not null;
create table if not exists public.history (
  id bigint generated always as identity primary key,
  path text not null, act text not null, label text, by_name text, by_id uuid,
  at timestamptz not null default now(), data jsonb
);
create index if not exists history_path on public.history (path, id);

create or replace function public.is_member() returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.members where id = auth.uid() and active) $$;
create or replace function public.can_edit() returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.members where id = auth.uid() and active and role in ('admin','staff')) $$;
create or replace function public.is_admin() returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.members where id = auth.uid() and active and role = 'admin') $$;

-- first account becomes the admin; every later account waits for approval
create or replace function public.new_member() returns trigger language plpgsql security definer set search_path = '' as $$
declare first boolean;
begin
  lock table public.members in exclusive mode;
  first := not exists (select 1 from public.members);
  insert into public.members (id, name, email, role, active)
  values (new.id, coalesce(nullif(trim(new.raw_user_meta_data->>'name'),''), new.email), new.email,
          case when first then 'admin' else 'staff' end, first);
  return new;
end $$;
drop trigger if exists portal_new_member on auth.users;
create trigger portal_new_member after insert on auth.users for each row execute function public.new_member();

create or replace function public.keep_admin() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if old.active and old.role = 'admin' and not (new.active and new.role = 'admin')
     and not exists (select 1 from public.members where id <> old.id and active and role = 'admin') then
    raise exception 'There must be at least one admin';
  end if;
  return new;
end $$;
drop trigger if exists portal_keep_admin on public.members;
create trigger portal_keep_admin before update on public.members for each row execute function public.keep_admin();

-- who and when are stamped here, so nobody can type them in
create or replace function public.stamp_doc() returns trigger language plpgsql security definer set search_path = '' as $$
declare who text := (select name from public.members where id = auth.uid());
begin
  if tg_op = 'INSERT' then
    new.created_by := who; new.created_at := now(); new.updated_by := null; new.updated_at := null; new.edits := 0;
  else
    new.path := old.path; new.col := old.col; new.created_by := old.created_by; new.created_at := old.created_at;
    new.updated_by := who; new.updated_at := now(); new.edits := old.edits + 1;
  end if;
  return new;
end $$;
drop trigger if exists portal_stamp on public.docs;
create trigger portal_stamp before insert or update on public.docs for each row execute function public.stamp_doc();

create or replace function public.log_doc() returns trigger language plpgsql security definer set search_path = '' as $$
declare r public.docs; a text;
begin
  if tg_op = 'DELETE' then r := old; a := 'Deleted';
  elsif tg_op = 'INSERT' then r := new; a := 'Raised';
  else r := new;
    a := case when coalesce(new.data->>'void','') = 'true' and coalesce(old.data->>'void','') <> 'true' then 'Cancelled'
              when coalesce(new.data->>'void','') <> 'true' and coalesce(old.data->>'void','') = 'true' then 'Made active again'
              else 'Edited' end;
  end if;
  insert into public.history (path, act, label, by_name, by_id, data)
  values (r.path, a, coalesce(r.data->>'no', r.data->>'name'), (select name from public.members where id = auth.uid()), auth.uid(), r.data - 'logo');
  return null;
end $$;
drop trigger if exists portal_log on public.docs;
create trigger portal_log after insert or update or delete on public.docs for each row execute function public.log_doc();

create or replace function public.touch(p_event text default '') returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_member() then return; end if;
  update public.members set last_seen = case when p_event = 'out' then null else now() end,
    last_login = case when p_event = 'in' then now() else last_login end where id = auth.uid();
  if p_event in ('in','out') then
    insert into public.history (path, act, by_name, by_id)
    select 'login', case when p_event = 'in' then 'Logged in' else 'Logged out' end, name, id from public.members where id = auth.uid();
  end if;
end $$;

alter table public.members enable row level security;
alter table public.docs enable row level security;
alter table public.history enable row level security;
revoke all on public.members, public.docs, public.history from anon, authenticated;
grant select on public.members, public.docs, public.history to authenticated;
grant update (name, role, active) on public.members to authenticated;
grant insert (path, col, data), update (data), delete on public.docs to authenticated;
revoke execute on function public.touch(text), public.new_member(), public.keep_admin(), public.stamp_doc(), public.log_doc() from public, anon, authenticated;
grant execute on function public.touch(text) to authenticated;

drop policy if exists m_read on public.members;
create policy m_read on public.members for select to authenticated using (id = auth.uid() or public.is_member());
drop policy if exists m_admin on public.members;
create policy m_admin on public.members for update to authenticated using (public.is_admin()) with check (public.is_admin());
drop policy if exists d_read on public.docs;
create policy d_read on public.docs for select to authenticated using (public.is_member());
drop policy if exists d_add on public.docs;
create policy d_add on public.docs for insert to authenticated with check (public.can_edit() and (col <> 'company' or public.is_admin()));
drop policy if exists d_edit on public.docs;
create policy d_edit on public.docs for update to authenticated using (public.can_edit() and (col <> 'company' or public.is_admin())) with check (public.can_edit());
drop policy if exists d_del on public.docs;
create policy d_del on public.docs for delete to authenticated using (public.is_admin());
drop policy if exists h_read on public.history;
create policy h_read on public.history for select to authenticated using (public.is_member());

do $$ begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'docs')
  then alter publication supabase_realtime add table public.docs; end if;
end $$;
