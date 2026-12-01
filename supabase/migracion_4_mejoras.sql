-- 25/11/2026: mejoras de la revisión del CRM
--  · permiso «oficina»: solo quien lo tiene (administración y coordinación) cambia los datos de oficina de una boda y la borra
--  · papelera de bodas borradas (30 días)
--  · reuniones de 4 horas como máximo y un administrador siempre puede terminarlas, aunque no participe
--  · columnas del aviso por correo de reuniones (ya existían en la base, faltaban en los .sql)
--  · bodas con el estado antiguo «Confirmada» pasan a «Cerrada»

-- ---------- permiso «oficina» ----------
update public.roles set secciones = array_append(secciones, 'oficina') where id in ('admin', 'coordinacion') and not ('oficina' = any(secciones));

-- Quien no tiene «oficina» solo puede cambiar lo que se rellena con los novios: la parte de reunión de la ficha,
-- la playlist, las peticiones de canciones y las incidencias. El resto se queda como estaba (sin error, para no
-- perder lo que sí puede cambiar).
create or replace function public.bodas_proteger() returns trigger
language plpgsql set search_path = public as $$
declare
  libres text[] := array['playlist', 'peticiones', 'incidencias', 'actualizadoPor'];
  ficha_libres text[] := array['coctel', 'cena', 'barra', 'fuegoFrio', 'happy', 'otros', 'importado'];
  foto_libres text[] := array['video', 'album', 'diseno', 'sello', 'horas'];
  k text; d jsonb; f jsonb; nf jsonb; ph jsonb;
begin
  if auth.uid() is null or public.puede('oficina') then return new; end if;
  d := old.data;
  foreach k in array libres loop
    if new.data ? k then d := jsonb_set(d, array[k], new.data -> k, true); end if;
  end loop;
  nf := new.data -> 'ficha';
  if jsonb_typeof(nf) = 'object' then
    f := coalesce(old.data -> 'ficha', '{}'::jsonb);
    foreach k in array ficha_libres loop
      if nf ? k then f := jsonb_set(f, array[k], nf -> k, true); end if;
    end loop;
    if jsonb_typeof(nf -> 'photomaton') = 'object' then
      ph := coalesce(f -> 'photomaton', '{}'::jsonb);
      foreach k in array foto_libres loop
        if nf -> 'photomaton' ? k then ph := jsonb_set(ph, array[k], nf -> 'photomaton' -> k, true); end if;
      end loop;
      f := jsonb_set(f, '{photomaton}', ph, true);
    end if;
    d := jsonb_set(d, '{ficha}', f, true);
  end if;
  new.data := d;
  return new;
end $$;
drop trigger if exists bodas_proteger on public.bodas;
create trigger bodas_proteger before update on public.bodas for each row execute function public.bodas_proteger();

drop policy if exists bodas_borrar on public.bodas;
create policy bodas_borrar on public.bodas for delete to authenticated using (public.puede('oficina'));

-- ---------- papelera ----------
create table if not exists public.bodas_papelera (
  id text primary key,
  data jsonb not null,
  eco jsonb,
  borrado timestamptz not null default now(),
  borrado_por text not null default ''
);
alter table public.bodas_papelera enable row level security;
drop policy if exists papelera_leer on public.bodas_papelera;
create policy papelera_leer on public.bodas_papelera for select to authenticated using (public.puede('oficina'));
revoke all on public.bodas_papelera from anon, authenticated;
grant select (id, data, borrado, borrado_por) on public.bodas_papelera to authenticated;

create or replace function public.borrar_boda(boda text) returns void
language plpgsql security definer set search_path = public as $$
declare b public.bodas; quien text;
begin
  if not public.puede('oficina') then raise exception 'Solo administración o coordinación pueden borrar bodas'; end if;
  select * into b from public.bodas where id = boda;
  if b.id is null then return; end if;
  select nombre into quien from public.perfiles where id = auth.uid();
  insert into public.bodas_papelera (id, data, eco, borrado, borrado_por)
  values (b.id, b.data, (select data from public.bodas_economico where boda_id = b.id), now(), coalesce(quien, ''))
  on conflict (id) do update set data = excluded.data, eco = excluded.eco, borrado = excluded.borrado, borrado_por = excluded.borrado_por;
  delete from public.bodas where id = b.id;
  delete from public.bodas_papelera where borrado < now() - interval '30 days';
end $$;

create or replace function public.restaurar_boda(boda text) returns void
language plpgsql security definer set search_path = public as $$
declare p public.bodas_papelera;
begin
  if not public.puede('oficina') then raise exception 'Solo administración o coordinación pueden recuperar bodas'; end if;
  select * into p from public.bodas_papelera where id = boda;
  if p.id is null then raise exception 'Esa boda ya no está en la papelera'; end if;
  if exists (select 1 from public.bodas where id = boda) then raise exception 'Ya existe una boda con ese identificador'; end if;
  insert into public.bodas (id, data, actualizado) values (p.id, p.data, now());
  if p.eco is not null then insert into public.bodas_economico (boda_id, data, actualizado) values (p.id, p.eco, now()); end if;
  delete from public.bodas_papelera where id = boda;
end $$;

revoke execute on function public.borrar_boda(text), public.restaurar_boda(text) from public, anon;
grant execute on function public.borrar_boda(text), public.restaurar_boda(text) to authenticated;

-- ---------- reuniones ----------
alter table public.reuniones add column if not exists aviso_enviado timestamptz;
alter table public.reuniones add column if not exists aviso_detalle jsonb;
alter table public.reuniones drop constraint if exists reunion_duracion;
alter table public.reuniones add constraint reunion_duracion check (hasta - desde <= interval '4 hours') not valid;

-- Un administrador (no temporal) puede terminar la reunión en curso aunque no participe en ella
create or replace function public.terminar_reunion(reunion uuid) returns void
language plpgsql security definer set search_path = public as $$
declare p public.perfiles;
begin
  select * into p from public.perfiles where id = auth.uid();
  if p.id is null or not public.perfil_valido(p) or p.rol <> 'admin' or p.temporal then raise exception 'Solo un administrador puede terminar la reunión'; end if;
  update public.reuniones set cancelada = true, cancelada_el = now() where id = reunion and not cancelada;
end $$;
revoke execute on function public.terminar_reunion(uuid) from public, anon;
grant execute on function public.terminar_reunion(uuid) to authenticated;

-- mi_estado: a un administrador bloqueado por una reunión ya no se le echa; ve la reunión y puede terminarla
create or replace function public.mi_estado() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare p public.perfiles; motivo text; m public.reuniones; reunion jsonb; es_adm boolean;
begin
  select * into p from public.perfiles where id = auth.uid();
  if p.id is null then return jsonb_build_object('ok', false, 'motivo', 'Este usuario no tiene acceso al CRM', 'ahora', now()); end if;
  if not p.activo then motivo := 'Cuenta desactivada por un administrador';
  elsif p.revocado then motivo := 'Acceso temporal revocado por un administrador';
  elsif p.temporal and now() < p.valido_desde then motivo := 'Este acceso temporal se activa el ' || to_char(p.valido_desde at time zone 'Europe/Madrid', 'DD/MM/YYYY "a las" HH24:MI');
  elsif p.temporal and now() >= p.valido_hasta then motivo := 'La contraseña temporal caducó';
  end if;
  es_adm := p.rol = 'admin' and not p.temporal;
  if motivo is null and public.reunion_bloquea(p.id) then
    select * into m from public.reuniones r where not r.cancelada and now() >= r.desde and now() < r.hasta and p.id = any(r.participantes)
      and not exists (select 1 from public.reunion_asistencia a where a.reunion_id = r.id and a.user_id = p.id)
      order by r.desde limit 1;
    if m.id is not null then
      reunion := jsonb_build_object('id', m.id, 'titulo', m.titulo, 'desde', m.desde, 'hasta', m.hasta, 'pendiente', true, 'admin', es_adm);
    else
      select * into m from public.reuniones r where not r.cancelada and now() >= r.desde and now() < r.hasta order by r.hasta desc limit 1;
      if es_adm then
        reunion := jsonb_build_object('id', m.id, 'titulo', m.titulo, 'desde', m.desde, 'hasta', m.hasta, 'pendiente', true, 'admin', true, 'soloTerminar', true);
      else
        motivo := 'Hay una reunión en curso hasta las ' || to_char(m.hasta at time zone 'Europe/Madrid', 'HH24:MI') || '. Solo pueden entrar sus participantes';
      end if;
    end if;
  end if;
  return jsonb_build_object('ok', motivo is null, 'motivo', coalesce(motivo, ''), 'ahora', now(), 'perfil', to_jsonb(p), 'reunion', reunion);
end $$;

-- ---------- datos ----------
update public.bodas set data = jsonb_set(data, '{estado}', '"Cerrada"') where data ->> 'estado' = 'Confirmada';

