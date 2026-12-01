-- 01/12/2026: portal de los novios
-- Cada boda puede tener un enlace privado (token largo y aleatorio) con el que los novios, sin cuenta del CRM,
-- rellenan su playlist por momentos y el timing del día. Lo que escriben se guarda en public.bodas_portal
-- (aparte de la boda, para que nadie del equipo lo pise al guardar la ficha) y el CRM lo enseña en la ficha.
--
-- Seguridad:
--  · Los novios no leen ni escriben ninguna tabla. Solo pueden llamar a portal_leer y portal_guardar con su token,
--    que devuelven/guardan únicamente los datos de SU boda (sin teléfonos, precios ni datos de oficina).
--  · El equipo ve bodas_portal si puede ver bodas; crear, cambiar o desactivar enlaces exige el permiso «oficina».

create table if not exists public.bodas_portal (
  boda_id text primary key,
  token text not null unique,
  activo boolean not null default true,
  hasta date,                                   -- último día en que los novios pueden hacer cambios (null = sin límite)
  data jsonb not null default '{}'::jsonb,      -- lo que rellenan los novios
  creado timestamptz not null default now(),
  creado_por text not null default '',
  actualizado timestamptz,                      -- última vez que los novios guardaron
  enviado timestamptz,                          -- cuándo pulsaron «He terminado»
  visto timestamptz                             -- última vez que abrieron el enlace
);

alter table public.bodas_portal enable row level security;
drop policy if exists portal_leer_equipo on public.bodas_portal;
create policy portal_leer_equipo on public.bodas_portal for select to authenticated using (public.puede('bodas'));
revoke all on public.bodas_portal from anon, authenticated;
grant select on public.bodas_portal to authenticated;

-- ---------- equipo: crear, renovar, activar/desactivar y fecha límite ----------
-- accion: 'crear' (si no existe), 'renovar' (token nuevo: el enlace anterior deja de funcionar),
--         'activar', 'desactivar', 'hasta' (cambia la fecha límite; null la quita)
create or replace function public.portal_gestionar(boda text, accion text, limite date default null) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.bodas_portal; quien text; nuevo text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
begin
  if not public.puede('oficina') then raise exception 'Solo administración o coordinación pueden gestionar el enlace de los novios'; end if;
  if not exists (select 1 from public.bodas where id = boda) then raise exception 'Esa boda no existe'; end if;
  select nombre into quien from public.perfiles where id = auth.uid();
  if accion = 'crear' then
    insert into public.bodas_portal (boda_id, token, hasta, creado_por) values (boda, nuevo, limite, coalesce(quien, ''))
    on conflict (boda_id) do nothing;
  elsif accion = 'renovar' then
    update public.bodas_portal set token = nuevo, activo = true where boda_id = boda;
  elsif accion = 'activar' then
    update public.bodas_portal set activo = true where boda_id = boda;
  elsif accion = 'desactivar' then
    update public.bodas_portal set activo = false where boda_id = boda;
  elsif accion = 'hasta' then
    update public.bodas_portal set hasta = limite where boda_id = boda;
  else
    raise exception 'Acción desconocida';
  end if;
  select * into r from public.bodas_portal where boda_id = boda;
  return to_jsonb(r);
end $$;

-- ---------- novios (sin cuenta): leer y guardar con el token ----------
create or replace function public.portal_leer(t text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.bodas_portal; b jsonb; f jsonb;
begin
  if t is null or length(t) < 40 then return jsonb_build_object('ok', false, 'motivo', 'Enlace no válido'); end if;
  select * into r from public.bodas_portal where token = t;
  if r.boda_id is null then return jsonb_build_object('ok', false, 'motivo', 'Enlace no válido'); end if;
  if not r.activo then return jsonb_build_object('ok', false, 'motivo', 'Este enlace está desactivado. Pide uno nuevo a IZONE Events'); end if;
  select data into b from public.bodas where id = r.boda_id;
  if b is null then return jsonb_build_object('ok', false, 'motivo', 'Enlace no válido'); end if;
  update public.bodas_portal set visto = now() where boda_id = r.boda_id;
  f := coalesce(b -> 'ficha', '{}'::jsonb);
  return jsonb_build_object(
    'ok', true,
    'boda', jsonb_build_object(
      'n1', split_part(trim(coalesce(b #>> '{novios,n1,nombre}', '')), ' ', 1),
      'n2', split_part(trim(coalesce(b #>> '{novios,n2,nombre}', '')), ' ', 1),
      'fecha', b ->> 'fecha',
      'lugar', coalesce(b #>> '{lugar,nombre}', ''),
      'localidad', coalesce(b #>> '{lugar,localidad}', ''),
      'horaInicio', coalesce(b ->> 'horaInicio', ''),
      'happy', coalesce(f #>> '{happy,tipo}', ''),
      'fuegoFrio', coalesce(f ->> 'tiradasFF', ''),
      'photomaton', coalesce(f #>> '{photomaton,modelo}', ''),
      'extras', coalesce(f -> 'extras', '{}'::jsonb),
      -- lo que ya sabe IZONE del timing, para que los novios lo vean de partida
      'ficha', jsonb_build_object(
        'ceremonia', coalesce(f #>> '{ceremonia,hora}', ''), 'ceremoniaLugar', coalesce(f #>> '{ceremonia,lugar}', ''),
        'coctel', coalesce(f #>> '{coctel,hora}', ''), 'cena', coalesce(f #>> '{cena,hora}', ''),
        'barra', coalesce(f #>> '{barra,hora}', ''), 'finBarra', coalesce(f #>> '{barra,fin}', ''),
        'recena', coalesce(f #>> '{otros,recena}', ''), 'autobus', coalesce(f #>> '{otros,autobus}', ''),
        'playlist', coalesce(b #>> '{playlist,url}', ''))),
    'editable', r.hasta is null or current_date <= r.hasta,
    'hasta', r.hasta,
    'data', r.data,
    'actualizado', r.actualizado,
    'enviado', r.enviado);
end $$;

create or replace function public.portal_guardar(t text, datos jsonb, enviar boolean default false) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.bodas_portal;
begin
  if t is null or length(t) < 40 then raise exception 'Enlace no válido'; end if;
  select * into r from public.bodas_portal where token = t;
  if r.boda_id is null or not exists (select 1 from public.bodas where id = r.boda_id) then raise exception 'Enlace no válido'; end if;
  if not r.activo then raise exception 'Este enlace está desactivado'; end if;
  if r.hasta is not null and current_date > r.hasta then raise exception 'El plazo para hacer cambios terminó el %', to_char(r.hasta, 'DD/MM/YYYY'); end if;
  if jsonb_typeof(datos) <> 'object' then raise exception 'Datos no válidos'; end if;
  if octet_length(datos::text) > 200000 then raise exception 'Hay demasiado texto. Acorta las notas o la lista de canciones'; end if;
  update public.bodas_portal
     set data = datos, actualizado = now(), enviado = case when enviar then now() else enviado end
   where boda_id = r.boda_id
   returning * into r;
  return jsonb_build_object('ok', true, 'actualizado', r.actualizado, 'enviado', r.enviado);
end $$;

revoke execute on function public.portal_gestionar(text, text, date) from public, anon;
grant execute on function public.portal_gestionar(text, text, date) to authenticated;
revoke execute on function public.portal_leer(text), public.portal_guardar(text, jsonb, boolean) from public;
grant execute on function public.portal_leer(text), public.portal_guardar(text, jsonb, boolean) to anon, authenticated;

-- el CRM ve al momento lo que guardan los novios
do $$ begin
  begin alter publication supabase_realtime add table public.bodas_portal; exception when others then null; end;
end $$;
