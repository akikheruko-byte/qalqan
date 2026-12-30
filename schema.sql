-- ============================================================
--  QALQAN: база данных. Вставьте ВЕСЬ этот текст в Supabase → SQL Editor.
--  ШАГ 1. Замените слова ПРИДУМАЙТЕ-ПАРОЛЬ на свой пароль администратора
--         (не меньше 8 символов, кавычки по краям оставьте).
--  ШАГ 2. Нажмите Run. Должно появиться «Success».
--  Забыли пароль? Впишите новый и снова нажмите Run: результаты участников не пропадут.
-- ============================================================

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

-- участники: одна строка на человека
create table if not exists public.qalqan_players (
  id          uuid primary key,
  name        text not null,
  age         text,
  lang        text,
  xp          int  not null default 0,
  lessons     int  not null default 0,
  videos      int  not null default 0,
  games       int  not null default 0,
  senior      int  not null default 0,
  correct     int  not null default 0,
  total       int  not null default 0,
  pre         int,
  post        int,
  by_type     jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- результаты: одна строка на каждую игру, тест, урок и видео
create table if not exists public.qalqan_results (
  id          uuid primary key,
  player_id   uuid not null references public.qalqan_players(id) on delete cascade,
  kind        text not null,
  ref         text,
  score       int,
  ok          int,
  total       int,
  win         boolean,
  played_at   timestamptz not null default now()
);
create index if not exists qalqan_results_player on public.qalqan_results(player_id, played_at desc);

-- пароль администратора хранится только в зашифрованном виде
create table if not exists public.qalqan_admin_secret (id int primary key check (id = 1), hash text not null);

-- Таблицы закрыты для всех: участники не могут прочитать чужие имена и результаты.
alter table public.qalqan_players      enable row level security;
alter table public.qalqan_results      enable row level security;
alter table public.qalqan_admin_secret enable row level security;
revoke all on public.qalqan_players, public.qalqan_results, public.qalqan_admin_secret from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on public.qalqan_players, public.qalqan_results, public.qalqan_admin_secret from anon, authenticated;
  end if;
end $$;

do $$
declare p text := 'ПРИДУМАЙТЕ-ПАРОЛЬ';
begin
  if p = 'ПРИДУМАЙТЕ' || '-ПАРОЛЬ' then raise exception 'Сначала замените ПРИДУМАЙТЕ-ПАРОЛЬ на свой пароль'; end if;
  if length(p) < 8 then raise exception 'Пароль слишком короткий: нужно не меньше 8 символов'; end if;
  insert into public.qalqan_admin_secret(id, hash) values (1, extensions.crypt(p, extensions.gen_salt('bf', 10)))
  on conflict (id) do update set hash = excluded.hash;
end $$;

-- запись прогресса: игра вызывает её сама
create or replace function public.qalqan_save(p jsonb) returns text
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := (p->>'id')::uuid; r jsonb;
begin
  if length(p::text) > 60000 or jsonb_array_length(coalesce(p->'results', '[]'::jsonb)) > 100 then raise exception 'too large'; end if;
  insert into public.qalqan_players as t (id, name, age, lang, xp, lessons, videos, games, senior, correct, total, pre, post, by_type, updated_at)
  values (v_id, left(coalesce(nullif(trim(p->>'name'), ''), '?'), 24), left(p->>'age', 10), left(p->>'lang', 2),
    coalesce((p->>'xp')::int, 0), coalesce((p->>'lessons')::int, 0), coalesce((p->>'videos')::int, 0), coalesce((p->>'games')::int, 0),
    coalesce((p->>'senior')::int, 0), coalesce((p->>'correct')::int, 0), coalesce((p->>'total')::int, 0),
    (p->>'pre')::int, (p->>'post')::int, coalesce(p->'by_type', '{}'::jsonb), now())
  on conflict (id) do update set name = excluded.name, age = excluded.age, lang = excluded.lang, xp = excluded.xp, lessons = excluded.lessons,
    videos = excluded.videos, games = excluded.games, senior = excluded.senior, correct = excluded.correct, total = excluded.total,
    pre = excluded.pre, post = excluded.post, by_type = excluded.by_type, updated_at = now();
  for r in select * from jsonb_array_elements(coalesce(p->'results', '[]'::jsonb)) loop
    insert into public.qalqan_results (id, player_id, kind, ref, score, ok, total, win, played_at)
    values ((r->>'id')::uuid, v_id, left(r->>'kind', 12), left(r->>'ref', 20), (r->>'score')::int, (r->>'ok')::int, (r->>'total')::int, (r->>'win')::boolean,
      least(now(), coalesce(to_timestamp((r->>'at')::double precision / 1000), now())))
    on conflict (id) do nothing;
  end loop;
  return 'ok';
end $$;

create or replace function public.qalqan_check(pass text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.qalqan_admin_secret where hash = extensions.crypt(pass, hash)) then
    raise exception 'wrong password' using errcode = '28P01';
  end if;
end $$;

-- чтение всех результатов: только с паролем администратора
create or replace function public.qalqan_admin(pass text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform public.qalqan_check(pass);
  return jsonb_build_object('now', now(),
    'players', coalesce((select jsonb_agg(to_jsonb(x) order by x.updated_at desc) from (select * from public.qalqan_players order by updated_at desc limit 500) x), '[]'::jsonb),
    'results', coalesce((select jsonb_agg(to_jsonb(y) order by y.played_at desc) from (select * from public.qalqan_results order by played_at desc limit 3000) y), '[]'::jsonb));
end $$;

create or replace function public.qalqan_delete(pass text, player uuid) returns text
language plpgsql security definer set search_path = '' as $$
begin
  perform public.qalqan_check(pass);
  delete from public.qalqan_players where id = player;
  return 'ok';
end $$;

revoke all on function public.qalqan_check(text) from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on function public.qalqan_check(text) from anon, authenticated;
    grant execute on function public.qalqan_save(jsonb), public.qalqan_admin(text), public.qalqan_delete(text, uuid) to anon, authenticated;
  end if;
end $$;
notify pgrst, 'reload schema';
