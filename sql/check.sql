-- supabase-exposure-check: the inside check
-- Lists what logged-out visitors and signed-in users can reach through the Supabase API.
-- Paste into the Supabase SQL editor and run. It reads the catalog only: it changes nothing
-- and never selects from your tables.
-- If you expose schemas other than public, add them to the list below.

with target as (
  select array['public']::name[] as schemas
),
rels as (
  select
    c.oid,
    n.nspname,
    c.relname,
    c.relkind,
    c.relrowsecurity as rls_on,
    format('%I.%I', n.nspname, c.relname) as object,
    coalesce('security_invoker=true' = any (c.reloptions)
      or 'security_invoker=on' = any (c.reloptions)
      or 'security_invoker=1' = any (c.reloptions), false) as invoker_view
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  cross join target t
  where n.nspname = any (t.schemas)
    and c.relkind in ('r', 'p', 'f', 'v', 'm')
    and not exists (
      select 1 from pg_depend d
      where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.deptype = 'e'
    )
),
access as (
  select
    r.oid,
    g.role,
    has_any_column_privilege(g.role, r.oid, 'select') as can_select,
    has_any_column_privilege(g.role, r.oid, 'insert') as can_insert,
    has_any_column_privilege(g.role, r.oid, 'update') as can_update,
    has_table_privilege(g.role, r.oid, 'delete') as can_delete
  from rels r
  cross join (values ('anon'), ('authenticated')) g (role)
  where has_schema_privilege(g.role, r.nspname, 'usage')
),
verbs as (
  select
    oid,
    role,
    concat_ws(', ',
      case when can_select then 'read' end,
      case when can_insert then 'add' end,
      case when can_update then 'change' end,
      case when can_delete then 'delete' end) as verbs
  from access
),
policies as (
  -- One row for each policy, action and API role, where the role holds the matching grant
  select
    p.policyname,
    p.permissive = 'PERMISSIVE' as permissive,
    coalesce(p.qual, '') || ' ' || coalesce(p.with_check, '') as source,
    r.oid,
    r.object,
    v.action,
    a.role,
    -- Inserts are judged by WITH CHECK. Everything else is judged by USING.
    regexp_replace(lower(case when v.action = 'insert' then coalesce(p.with_check, p.qual) else p.qual end), '\s+', ' ', 'g') as rule
  from pg_policies p
  join rels r on r.nspname = p.schemaname and r.relname = p.tablename
  join access a on a.oid = r.oid and p.roles && array['public', a.role]::name[]
  cross join (values ('select'), ('insert'), ('update'), ('delete')) v (action)
  where r.rls_on
    and (p.cmd = 'ALL' or lower(p.cmd) = v.action)
    and case v.action
      when 'select' then a.can_select when 'insert' then a.can_insert
      when 'update' then a.can_update else a.can_delete end
),
judged as (
  select
    *,
    coalesce(rule = 'true' or (role = 'authenticated' and (
      rule ~ '^\(*(\( ?select )?auth\.uid\(\)( as uid\))? is not null\)*$'
      or rule ~ '^\(*(\( ?select )?auth\.role\(\)( as role\))? = ''authenticated''::text\)*$'
    )), false) as lets_everyone_in
  from policies
),
open_policies as (
  -- The widest access each open policy gives. A restrictive policy can still narrow it.
  select distinct on (o.oid, o.policyname, o.action)
    o.object,
    o.policyname,
    o.action,
    o.role as reachable_by,
    n.narrowed_by
  from judged o
  cross join lateral (
    select string_agg(quote_ident(x.policyname), ', ' order by x.policyname) as narrowed_by
    from judged x
    where x.oid = o.oid and x.action = o.action and x.role = o.role
      and not x.permissive and not x.lets_everyone_in
  ) n
  where o.permissive and o.lets_everyone_in
  order by o.oid, o.policyname, o.action, (n.narrowed_by is not null), o.role
),
findings as (
  -- 1. No row level security, and a role can reach the table
  select
    case when v.role = 'anon' then 1 else 2 end as rank,
    r.object,
    case when v.role = 'anon' then 'Anyone, without logging in' else 'Any signed-in user' end as who,
    format('can %s any row. %s', v.verbs,
      case when r.relkind = 'f' then 'Foreign tables ignore row level security.'
      else 'Row level security is off.' end) as problem,
    case when r.relkind = 'f' then format('revoke all on %s from anon, authenticated;', r.object)
      else format('alter table %s enable row level security; then add a policy for each action you need', r.object) end as next_step
  from rels r
  join verbs v on v.oid = r.oid and v.verbs <> ''
  where (r.relkind in ('r', 'p') and not r.rls_on) or r.relkind = 'f'

  union all
  -- 2. Views that run with their owner's rights
  select
    case when v.role = 'anon' then 1 else 2 end,
    r.object,
    case when v.role = 'anon' then 'Anyone, without logging in' else 'Any signed-in user' end,
    case when r.relkind = 'm'
      then 'can read this materialized view. Row level security does not apply to it.'
      else 'can read this view. It runs as its owner, so it can skip the row level security on the tables behind it.' end,
    case when r.relkind = 'm' then format('revoke select on %s from anon, authenticated;', r.object)
      else format('alter view %s set (security_invoker = true);', r.object) end
  from rels r
  join access a on a.oid = r.oid and a.can_select
  join verbs v on v.oid = r.oid and v.role = a.role
  where (r.relkind = 'v' and not r.invoker_view) or r.relkind = 'm'

  union all
  -- 3. Policies that let everyone through
  select
    g.rank,
    g.object,
    case when g.reachable_by = 'anon' then 'Anyone, without logging in' else 'Any signed-in user' end,
    case when g.narrowed_by is null
      then format('can %s any row, through the policy %s.', g.verbs, quote_ident(g.policyname))
      else format('could %s any row through the policy %s, but the restrictive policy %s limits it.', g.verbs, quote_ident(g.policyname), g.narrowed_by) end,
    case when g.narrowed_by is not null
      then 'Check that the restrictive policy compares a user column with auth.uid(). An MFA check, for example, still lets every user in.'
      when g.rank = 3
      then 'Fine for public content such as products or blog posts. Otherwise compare a user column with auth.uid().'
      else 'Compare a user column with auth.uid() in the policy.' end
  from (
    select
      o.object,
      o.policyname,
      o.reachable_by,
      o.narrowed_by,
      o.rank,
      string_agg(o.verb, ', ' order by o.verb_order) as verbs
    from (
      select
        *,
        case when narrowed_by is not null then 3 when reachable_by <> 'anon' then 2 when action = 'select' then 3 else 1 end as rank,
        case action when 'select' then 'read' when 'insert' then 'add' when 'update' then 'change' else 'delete' end as verb,
        array_position(array['select', 'insert', 'update', 'delete'], action) as verb_order
      from open_policies
    ) o
    group by o.object, o.policyname, o.reachable_by, o.narrowed_by, o.rank
  ) g

  union all
  -- 4. Policies that trust data the user can edit
  select distinct
    1,
    p.object,
    'Any signed-in user',
    format('can edit the value that the policy %s trusts. Users can change their own user_metadata.', quote_ident(p.policyname)),
    'Move the role or tenant to app_metadata, or to a table users cannot write to.'
  from policies p
  where p.permissive and p.role = 'authenticated' and p.source ~* 'user_metadata'

  union all
  -- 5. Functions that run with their owner's rights
  select
    3,
    format('%I.%I(%s)', n.nspname, f.proname, pg_get_function_identity_arguments(f.oid)),
    case when has_function_privilege('anon', f.oid, 'execute') then 'Anyone, without logging in' else 'Any signed-in user' end,
    'can call this function. It runs as its owner and can skip row level security.',
    'Check that it verifies auth.uid() itself, or revoke execute from public, anon and authenticated.'
  from pg_proc f
  join pg_namespace n on n.oid = f.pronamespace
  cross join target t
  where n.nspname = any (t.schemas)
    and f.prosecdef
    and f.prorettype not in ('trigger'::regtype, 'event_trigger'::regtype)
    and (has_function_privilege('anon', f.oid, 'execute') or has_function_privilege('authenticated', f.oid, 'execute'))
    and not exists (
      select 1 from pg_depend d
      where d.classid = 'pg_proc'::regclass and d.objid = f.oid and d.deptype = 'e'
    )
)
select severity, object, who, problem, next_step
from (
  select
    rank,
    case rank when 1 then 'CRITICAL' when 2 then 'HIGH' else 'REVIEW' end as severity,
    object, who, problem, next_step
  from findings
  union all
  select 9, 'CLEAR', '-', '-',
    'None of these checks found a problem. Policies can still be wrong, so test with two accounts.', '-'
  where not exists (select 1 from findings)
) report
order by rank, object, who, problem;
