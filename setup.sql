-- ============================================================
--  Club Turístico Cooperativo — Encuesta de Satisfacción
--  Script de configuración de base de datos en Supabase
--  Ejecutar en: Supabase Dashboard → SQL Editor → New query
-- ============================================================


-- ─── 1. TABLA DE RESPUESTAS ───────────────────────────────────────────────────

create table if not exists public.responses (
    id                   bigint      generated always as identity primary key,
    created_at           timestamptz not null default now(),
    factura              text        not null,

    -- Sección 1: Atención del personal
    q1_atencion          text,   -- Excelente / Buena / Regular / Mala
    q2_amable            text,   -- Sí / No
    q3_tiempo_atencion   text,   -- Sí / No
    q4_menu              text,   -- Sí / No / No estoy seguro/a

    -- Sección 2: Calidad de la comida
    q5_calidad           text,   -- Excelente / Buena / Regular / Mala
    q6_presentacion      text,   -- Sí / No
    q7_expectativas      text,   -- Sí / No
    q8_tiempo_entrega    text,   -- Sí / No
    q9_sabor             text,   -- Excelente / Bueno / Regular / Malo

    -- Sección 3: Experiencia general
    q10_bien_atendido    text,   -- Sí / No
    q11_mejoras          text,   -- Texto libre (puede ser NULL)
    q12_recomienda       text    -- Sí / No
);


-- ─── 2. ROW LEVEL SECURITY (RLS) ─────────────────────────────────────────────

alter table public.responses enable row level security;


-- ─── 3. POLÍTICAS DE ACCESO ───────────────────────────────────────────────────

-- Cualquier visitante puede insertar su respuesta (formulario público)
create policy "insert_public"
    on public.responses
    for insert
    to anon
    with check (true);

-- Solo usuarios autenticados (administradores) pueden leer
create policy "select_authenticated"
    on public.responses
    for select
    to authenticated
    using (true);

-- Solo usuarios autenticados pueden eliminar registros
create policy "delete_authenticated"
    on public.responses
    for delete
    to authenticated
    using (true);


-- ─── 4. ÍNDICES ───────────────────────────────────────────────────────────────

create index if not exists idx_responses_created_at
    on public.responses (created_at desc);

create index if not exists idx_responses_factura
    on public.responses (factura);


-- ─── 5. RATE LIMITING (anti-spam por IP) ──────────────────────────────────────
--
--  Lógica: máximo 5 envíos por IP en un período de 1 hora.
--  La IP se extrae del encabezado HTTP que Supabase inyecta automáticamente.
--  Si se supera el límite, la inserción es rechazada con un error claro.
--  Los registros de control se limpian solos cada vez que se ejecuta la función.

-- Tabla auxiliar: registro de envíos por IP
create table if not exists public.rate_limit_log (
    id         bigint      generated always as identity primary key,
    ip         text        not null,
    created_at timestamptz not null default now()
);

-- Solo el sistema puede leer/escribir esta tabla (no expuesta al anon)
alter table public.rate_limit_log enable row level security;

-- Índice para acelerar la consulta de conteo por IP y tiempo
create index if not exists idx_rate_limit_ip_time
    on public.rate_limit_log (ip, created_at desc);

-- Función que verifica y registra el intento de envío
create or replace function public.check_rate_limit()
returns trigger
language plpgsql
security definer                     -- corre con privilegios del owner, no del anon
set search_path = public
as $$
declare
    v_ip          text;
    v_count       integer;
    v_max_hits    constant integer  := 5;      -- máximo de envíos permitidos
    v_window      constant interval := '1 hour'; -- ventana de tiempo
begin
    -- Obtener la IP del cliente desde los headers HTTP de Supabase/PostgREST
    v_ip := coalesce(
        current_setting('request.headers', true)::json->>'x-forwarded-for',
        current_setting('request.headers', true)::json->>'x-real-ip',
        'unknown'
    );

    -- Limpiar registros viejos fuera de la ventana (mantenimiento automático)
    delete from public.rate_limit_log
    where created_at < now() - v_window;

    -- Contar cuántos envíos recientes tiene esta IP
    select count(*) into v_count
    from public.rate_limit_log
    where ip = v_ip
      and created_at > now() - v_window;

    -- Bloquear si supera el límite
    if v_count >= v_max_hits then
        raise exception
            using
                message    = 'RATE_LIMIT_EXCEEDED',
                detail     = 'Has enviado demasiadas respuestas en poco tiempo. Por favor intente más tarde.',
                errcode    = 'P0001';
    end if;

    -- Registrar este intento
    insert into public.rate_limit_log (ip) values (v_ip);

    return new;
end;
$$;

-- Trigger: se ejecuta ANTES de cada INSERT en responses
create or replace trigger trg_rate_limit
    before insert on public.responses
    for each row
    execute function public.check_rate_limit();


-- ─── LISTO ────────────────────────────────────────────────────────────────────
-- Después de ejecutar este script completo, vaya a:
--   Authentication → Users → Add user
-- para crear los usuarios administradores del panel /admin.
--
-- Límite configurado: 5 envíos por IP por hora.
-- Para ajustarlo edite v_max_hits y v_window en la función check_rate_limit().
