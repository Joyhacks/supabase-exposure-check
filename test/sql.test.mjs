import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PGlite } from '@electric-sql/pglite';

const check = readFileSync(new URL('../sql/check.sql', import.meta.url), 'utf8');
const ALICE = '11111111-1111-1111-1111-111111111111';
const BOB = '22222222-2222-2222-2222-222222222222';

// A minimal copy of the roles and helpers every Supabase project has.
async function project(sql) {
  const db = new PGlite();
  await db.exec(`
    create role anon; create role authenticated; create role service_role bypassrls;
    create schema auth;
    grant usage on schema public, auth to anon, authenticated, service_role;
    create function auth.jwt() returns jsonb language sql stable
      as $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;
    create function auth.uid() returns uuid language sql stable
      as $$ select (auth.jwt() ->> 'sub')::uuid $$;
    create function auth.role() returns text language sql stable
      as $$ select auth.jwt() ->> 'role' $$;
    create table notes (id int generated always as identity primary key, user_id uuid, body text);
    insert into notes (user_id, body) values ('${ALICE}', 'a'), ('${BOB}', 'b');
  `);
  await db.exec(sql);
  return db;
}
const report = async (db) => (await db.query(check)).rows;
const find = (rows, object, who) => rows.filter((r) => r.object === object && (!who || r.who.startsWith(who)));

// Runs a query the way the API would, so a finding is compared with what really happens.
async function as(db, role, sql, sub) {
  await db.exec('begin');
  try {
    const claims = JSON.stringify(sub ? { sub, role } : { role });
    await db.query(`select set_config('request.jwt.claims', $1, true)`, [claims]);
    await db.exec(`set local role ${role}`);
    const r = await db.query(sql);
    return r.rows.length || r.affectedRows || 0;
  } catch (e) {
    return e.code;
  } finally {
    await db.exec('rollback');
  }
}
const OWNER = `alter table notes enable row level security;
  grant select, insert, update, delete on notes to authenticated;
  create policy own on notes to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);`;

test('a table nobody was granted is not reported', async () => {
  const db = await project('');
  assert.equal(await as(db, 'anon', 'select * from notes'), '42501');
  assert.deepEqual((await report(db)).map((r) => r.severity), ['CLEAR']);
});

test('RLS off with a grant to anon is critical, and really readable', async () => {
  const db = await project('grant select, delete on notes to anon');
  assert.equal(await as(db, 'anon', 'select * from notes'), 2);
  const [f] = find(await report(db), 'public.notes', 'Anyone');
  assert.equal(f.severity, 'CRITICAL');
  assert.match(f.problem, /can read, delete any row/);
});

test('RLS off for signed-in users only is high', async () => {
  const db = await project('grant select on notes to authenticated');
  const rows = await report(db);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].severity, 'HIGH');
});

test('a grant on one column still counts', async () => {
  const db = await project('grant select (body) on notes to anon');
  assert.equal(await as(db, 'anon', 'select body from notes'), 2);
  assert.equal((await report(db))[0].severity, 'CRITICAL');
});

test('owner policies are clear, and keep Bob out', async () => {
  const db = await project(OWNER);
  assert.equal(await as(db, 'authenticated', 'select * from notes', ALICE), 1);
  assert.deepEqual((await report(db)).map((r) => r.severity), ['CLEAR']);
});

for (const [name, rule] of [
  ['true', 'true'],
  ['auth.uid() is not null', 'auth.uid() is not null'],
  ['a wrapped auth.uid() check', '(select auth.uid()) is not null'],
  ["auth.role() = 'authenticated'", "auth.role() = 'authenticated'"],
  ["a wrapped auth.role() check", "(select auth.role()) = 'authenticated'"],
]) {
  test(`a read policy of ${name} is high, and leaks across users`, async () => {
    const db = await project(`alter table notes enable row level security; grant select on notes to authenticated;
      create policy p on notes for select to authenticated using (${rule})`);
    assert.equal(await as(db, 'authenticated', 'select * from notes', ALICE), 2);
    const rows = await report(db);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].severity, 'HIGH');
  });
}

test('a signed-in check on a policy open to public is not blamed on visitors', async () => {
  const db = await project(`alter table notes enable row level security; grant select on notes to anon, authenticated;
    create policy p on notes for select using (auth.uid() is not null)`);
  assert.equal(await as(db, 'anon', 'select * from notes'), 0);
  const rows = await report(db);
  assert.deepEqual(rows.map((r) => [r.severity, r.who]), [['HIGH', 'Any signed-in user']]);
});

test('public read is for review, public write is critical', async () => {
  const db = await project(`alter table notes enable row level security; grant select, update on notes to anon;
    create policy r on notes for select using (true); create policy w on notes for update using (true)`);
  assert.equal(await as(db, 'anon', `update notes set body = 'x'`), 2);
  const rows = await report(db);
  assert.deepEqual(rows.map((r) => r.severity), ['CRITICAL', 'REVIEW']);
  assert.match(rows[0].problem, /can change any row/);
});

test('an open policy without the grant is not reported', async () => {
  const db = await project(`alter table notes enable row level security;
    create policy r on notes for select using (true)`);
  assert.equal(await as(db, 'anon', 'select * from notes'), '42501');
  assert.equal((await report(db))[0].severity, 'CLEAR');
});

test('an insert policy is judged by WITH CHECK', async () => {
  const db = await project(`alter table notes enable row level security; grant insert on notes to authenticated;
    create policy i on notes for insert to authenticated with check (true)`);
  assert.equal(await as(db, 'authenticated', `insert into notes (user_id) values ('${BOB}')`, ALICE), 1);
  assert.match((await report(db))[0].problem, /can add any row/);
});

test('a default view skips RLS and is critical; security_invoker fixes it', async () => {
  const db = await project(`${OWNER} create view all_notes as select * from notes; grant select on all_notes to anon`);
  assert.equal(await as(db, 'anon', 'select * from all_notes'), 2);
  assert.equal(find(await report(db), 'public.all_notes', 'Anyone')[0].severity, 'CRITICAL');
  await db.exec('alter view all_notes set (security_invoker = true)');
  assert.equal(await as(db, 'anon', 'select * from all_notes'), '42501');
  assert.equal((await report(db))[0].severity, 'CLEAR');
});

test('a materialized view is reported', async () => {
  const db = await project(`${OWNER} create materialized view totals as select count(*) from notes; grant select on totals to authenticated`);
  assert.equal(find(await report(db), 'public.totals')[0].severity, 'HIGH');
});

test('trusting user_metadata is critical', async () => {
  const db = await project(`alter table notes enable row level security; grant select on notes to authenticated;
    create policy a on notes for select to authenticated using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')`);
  const rows = await report(db);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].severity, 'CRITICAL');
});

test('security definer functions are for review, triggers are ignored', async () => {
  const db = await project(`create function wipe(n int) returns void language sql security definer as 'delete from notes';
    create function tg() returns trigger language plpgsql security definer as 'begin return new; end'`);
  assert.deepEqual((await report(db)).map((r) => [r.severity, r.object]), [['REVIEW', 'public.wipe(n integer)']]);
  await db.exec('revoke execute on function wipe(int) from public, anon, authenticated');
  assert.equal((await report(db))[0].severity, 'CLEAR');
});

test('a restrictive policy that narrows an open one is for review', async () => {
  const db = await project(`alter table notes enable row level security; grant select on notes to authenticated;
    create policy wide on notes for select to authenticated using (true);
    create policy narrow on notes as restrictive for select to authenticated using (auth.uid() = user_id)`);
  assert.equal(await as(db, 'authenticated', 'select * from notes', ALICE), 1);
  const rows = await report(db);
  assert.deepEqual(rows.map((r) => r.severity), ['REVIEW']);
  assert.match(rows[0].problem, /wide.*restrictive policy narrow/);
});

test('a restrictive policy that narrows nothing changes nothing', async () => {
  for (const policy of [
    'for select to authenticated using (true)',
    'for select to authenticated using (auth.uid() is not null)',
    'for delete to authenticated using (auth.uid() = user_id)',
    'for select to anon using (false)',
  ]) {
    const db = await project(`alter table notes enable row level security; grant select on notes to authenticated;
      create policy wide on notes for select to authenticated using (true);
      create policy extra on notes as restrictive ${policy}`);
    assert.equal(await as(db, 'authenticated', 'select * from notes', ALICE), 2, policy);
    assert.deepEqual((await report(db)).map((r) => r.severity), ['HIGH'], policy);
  }
});

test('a restrictive policy that only stops visitors leaves signed-in users reported', async () => {
  const db = await project(`alter table notes enable row level security; grant select on notes to anon, authenticated;
    create policy wide on notes for select using (true);
    create policy members on notes as restrictive for select using (auth.uid() is not null)`);
  assert.equal(await as(db, 'anon', 'select * from notes'), 0);
  assert.equal(await as(db, 'authenticated', 'select * from notes', ALICE), 2);
  assert.deepEqual((await report(db)).map((r) => [r.severity, r.who]), [['HIGH', 'Any signed-in user']]);
});

test('a policy is only blamed on the roles it names', async () => {
  const db = await project(`alter table notes enable row level security; grant select on notes to authenticated;
    create policy p on notes for select to anon using (true)`);
  assert.equal(await as(db, 'authenticated', 'select * from notes', ALICE), 0);
  assert.deepEqual((await report(db)).map((r) => r.severity), ['CLEAR']);
});

test('a user_metadata policy nobody can use is not reported', async () => {
  const rule = `using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')`;
  for (const sql of [
    `create policy p on notes for select to authenticated ${rule}`,
    `grant select on notes to authenticated; create policy p on notes for delete to authenticated ${rule}`,
    `grant select on notes to authenticated; create policy p on notes for select to anon ${rule}`,
  ]) {
    const db = await project(`alter table notes enable row level security; ${sql}`);
    assert.deepEqual((await report(db)).map((r) => r.severity), ['CLEAR'], sql);
  }
});

test('odd names are quoted', async () => {
  const db = await project(`create table "Order Items" (id int); grant select on "Order Items" to anon`);
  assert.equal(find(await report(db), 'public."Order Items"').length, 1);
});

test('the check runs in a read-only transaction', async () => {
  const db = await project('grant select on notes to anon');
  await db.exec('begin read only');
  assert.ok((await report(db)).length > 0);
  await db.exec('rollback');
});

test('it works for a role that is not a superuser', async () => {
  const db = await project('grant select on notes to anon; create role editor nosuperuser');
  await db.exec('set role editor');
  assert.equal((await report(db))[0].severity, 'CRITICAL');
});
