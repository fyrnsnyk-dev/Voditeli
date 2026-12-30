-- Шаг 21. Закрывает лишний доступ, найденный проверкой безопасности.
-- Запустить весь файл в Supabase -> SQL Editor (после шага 20). Безопасно запускать повторно.
-- Данные, расчёты и документы не меняет — только права доступа.

-- 0) сначала измеряем: сколько строк служебных списков видел посторонний без входа ДО исправления
drop table if exists pg_temp.z_do;
create temp table z_do (obj text, strok_do text, strok_posle text, stolbcy text);
do $$
declare v text; c text;
begin
  foreach v in array array['invoice_suspects', 'invoice_week_totals'] loop
    continue when to_regclass('public.' || v) is null;
    begin
      perform set_config('role', 'anon', true);
      execute format('select count(*)::text from public.%I', v) into c;
    exception when insufficient_privilege then c := 'закрыто'; when others then c := 'не удалось проверить: ' || sqlerrm;
    end;
    perform set_config('role', 'none', true);
    insert into z_do(obj, strok_do, stolbcy)
      select v, c, string_agg(column_name, ', ' order by ordinal_position)
        from information_schema.columns where table_schema = 'public' and table_name = v;
  end loop;
end $$;

-- 1) служебные списки: программа ими не пользуется, закрываем для всех, кроме самого Supabase
do $$
declare r record;
begin
  for r in select c.relname, c.relkind from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'public' and c.relname in ('invoice_suspects', 'invoice_week_totals') loop
    execute format('revoke all on public.%I from public, anon, authenticated', r.relname);
    if r.relkind = 'v' then execute format('alter view public.%I set (security_invoker = on)', r.relname);
    elsif r.relkind = 'r' then execute format('alter table public.%I enable row level security', r.relname); end if;
  end loop;
end $$;

-- 2) посторонний без входа не имеет прав ни на одну таблицу (страница приглашения работает через функции ref_public / ref_register)
revoke all on all tables in schema public from anon;
alter default privileges in schema public revoke all on tables from anon;
revoke execute on function public.current_driver_id() from public, anon;
grant execute on function public.current_driver_id() to authenticated, service_role;

-- 3) эти таблицы пишет только сервер: вошедшим запись не нужна
revoke insert, update, delete, truncate on public.admins, public.ksef_invoices, public.ksef_sync_log, public.vat_nip_cache from authenticated;

-- 4) старая привязка водителя по номеру (осталась от входа по SMS): при входе по коду не нужна
revoke execute on function public.claim_driver() from public, anon, authenticated;

-- 5) водитель не может сам проставить служебные отметки в своём документе
create or replace function public.invoices_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and not public.is_admin() then
    new.owner_ok_at := null; new.ksef_number := null; new.acc_batch := null;
    new.auto_accepted := false; new.reject_reason := null; new.uploaded_at := now();
  end if;
  return new;
end $$;
revoke all on function public.invoices_guard() from public, anon, authenticated;
drop trigger if exists invoices_aa_guard_trg on public.invoices;
create trigger invoices_aa_guard_trg before insert on public.invoices
for each row execute function public.invoices_guard();

-- 6) проверка ПОСЛЕ
do $$
declare v text; c text;
begin
  for v in select obj from z_do loop
    begin
      perform set_config('role', 'anon', true);
      execute format('select count(*)::text from public.%I', v) into c;
    exception when insufficient_privilege then c := 'закрыто'; when others then c := 'не удалось проверить: ' || sqlerrm;
    end;
    perform set_config('role', 'none', true);
    update z_do set strok_posle = c where obj = v;
  end loop;
end $$;
select obj as chto, strok_do as videl_postoronnij_do, strok_posle as vidit_teper, stolbcy as kakie_dannye from z_do
union all
select 'таблиц, открытых постороннему', '', count(*)::text, coalesce(string_agg(c.relname, ', '), '')
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public' and c.relkind in ('r', 'p', 'v', 'm')
   and has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE');
