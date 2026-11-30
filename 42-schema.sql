-- New app: branch On/Off + Area Managers. Zero data here; real data is loaded into the database only.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
set search_path=public,extensions;

create table areas(id uuid primary key default gen_random_uuid(), name text not null unique, sort int default 0, created_at timestamptz default now());
create table branches(id uuid primary key default gen_random_uuid(), code text not null unique, name text not null, area_id uuid references areas(id) on delete set null, created_at timestamptz default now());
create table staff(id uuid primary key default gen_random_uuid(), name text not null, phone text not null unique, pin_hash text, branch_id uuid references branches(id) on delete cascade, status text not null default 'Off' check (status in ('On','Off')), updated_at timestamptz default now());
create table admin_cfg(id int primary key default 1 check (id=1), pass_hash text);
create table sessions(token text primary key default encode(gen_random_bytes(24),'hex'), role text not null check (role in ('admin','staff')), staff_id uuid references staff(id) on delete cascade, created_at timestamptz default now(), expires_at timestamptz default now()+interval '60 days');
create table act_log(id bigserial primary key, at timestamptz default now(), actor text, action text, name text, phone text, branch text, status text, old_name text, old_phone text, n int, undone boolean default false, undo jsonb);
create table login_fail(k text primary key, n int default 0, last_at timestamptz default now());

alter table areas enable row level security; alter table branches enable row level security; alter table staff enable row level security;
alter table admin_cfg enable row level security; alter table sessions enable row level security; alter table act_log enable row level security; alter table login_fail enable row level security;
-- no policies: nothing readable through the public API except via the RPCs below (security definer)

create function _norm(p text) returns text language sql immutable as $$ select regexp_replace(coalesce(p,''),'[^0-9]','','g') $$;
create function _sess(p_token text) returns sessions language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; begin select * into s from sessions where token=p_token and expires_at>now();
 if not found then raise exception 'auth'; end if; return s; end $$;
create function _admin(p_token text) returns void language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; begin s:=_sess(p_token); if s.role<>'admin' then raise exception 'auth'; end if; end $$;
create function _throttle(k text) returns boolean language plpgsql security definer set search_path=public,extensions as $$
declare r login_fail; begin select * into r from login_fail where login_fail.k=_throttle.k;
 if found and r.n>=8 and r.last_at>now()-interval '10 minutes' then return false; end if; return true; end $$;
create function _fail(k text) returns void language sql security definer set search_path=public,extensions as $$
 insert into login_fail(k,n,last_at) values(k,1,now()) on conflict(k) do update set n=case when login_fail.last_at<now()-interval '10 minutes' then 1 else login_fail.n+1 end,last_at=now() $$;

create function app_login(p_phone text, p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s staff; t text; k text:=_norm(p_phone); a admin_cfg;
begin
 if not _throttle('l:'||k) then return jsonb_build_object('fail','حاول بعد شوية'); end if;
 if lower(trim(p_phone))='admin' then
  select * into a from admin_cfg;
  if a.pass_hash is null or a.pass_hash<>crypt(p_pin,a.pass_hash) then perform _fail('l:admin'); return jsonb_build_object('fail','الرقم أو الـPIN غلط'); end if;
  insert into sessions(role) values('admin') returning token into t; return jsonb_build_object('token',t,'role','admin');
 end if;
 select * into s from staff where _norm(phone)=k;
 if not found or s.pin_hash is null or s.pin_hash<>crypt(p_pin,s.pin_hash) then perform _fail('l:'||k); return jsonb_build_object('fail','الرقم أو الـPIN غلط'); end if;
 insert into sessions(role,staff_id) values('staff',s.id) returning token into t;
 return jsonb_build_object('token',t,'role','staff','name',s.name,'id',s.id);
end $$;

create function app_activate(p_phone text, p_pin text, p_code text, p_name text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare b branches; s staff; k text:=_norm(p_phone);
begin
 if length(k)<8 or length(coalesce(p_pin,''))<4 or length(p_pin)>6 or p_pin !~ '^[0-9]+$' then return jsonb_build_object('fail','الرقم أو الـPIN مش مظبوط (٤ لـ٦ أرقام)'); end if;
 select * into b from branches where upper(code)=upper(trim(p_code));
 if not found then return jsonb_build_object('fail','كود الفرع غلط'); end if;
 select * into s from staff where _norm(phone)=k;
 if found then
  if s.pin_hash is not null then return jsonb_build_object('fail','الحساب ده متفعّل، ادخل بالـPIN'); end if;
  update staff set pin_hash=crypt(p_pin,gen_salt('bf')) where id=s.id;
 else
  if length(trim(coalesce(p_name,'')))<2 then return jsonb_build_object('fail','اكتب اسمك'); end if;
  insert into staff(name,phone,pin_hash,branch_id) values(trim(p_name),k,crypt(p_pin,gen_salt('bf')),b.id);
  insert into act_log(actor,action,name,phone,branch) values(trim(p_name),'join',trim(p_name),k,b.name);
 end if;
 return jsonb_build_object('ok',true);
end $$;

create function app_data(p_token text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions;
begin s:=_sess(p_token);
 return jsonb_build_object(
  'me',jsonb_build_object('role',s.role,'id',s.staff_id),
  'branches',coalesce((select jsonb_agg(jsonb_build_object('id',id,'code',code,'name',name,'areaId',area_id) order by code) from branches),'[]'),
  'staff',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'phone',phone,'status',status,'branchId',branch_id)) from staff),'[]'),
  'areas',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name) order by sort,name) from areas),'[]'));
end $$;

create function app_logout(p_token text) returns jsonb language sql security definer set search_path=public,extensions as $$ delete from sessions where token=p_token returning jsonb_build_object('ok',true) $$;

-- admin only: areas
create function app_add_area(p_token text, p_name text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare r uuid; begin perform _admin(p_token);
 if length(trim(coalesce(p_name,'')))<2 then return jsonb_build_object('fail','اكتب الاسم'); end if;
 insert into areas(name,sort) values(trim(p_name),(select coalesce(max(sort),0)+1 from areas)) on conflict do nothing returning id into r;
 if r is null then return jsonb_build_object('fail','موجود بالفعل'); end if; return jsonb_build_object('ok',true,'id',r); end $$;
create function app_rename_area(p_token text, p_id uuid, p_name text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
begin perform _admin(p_token); update areas set name=trim(p_name) where id=p_id; return jsonb_build_object('ok',true); exception when unique_violation then return jsonb_build_object('fail','موجود بالفعل'); end $$;
create function app_delete_area(p_token text, p_id uuid) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
begin perform _admin(p_token); delete from areas where id=p_id; return jsonb_build_object('ok',true); end $$;
-- assign branches to a manager by code list (replaces his list; codes taken from another manager move)
create function app_set_area_branches(p_token text, p_id uuid, p_codes text[]) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare miss text[]; begin perform _admin(p_token);
 select coalesce(array_agg(c),'{}') into miss from unnest(p_codes) c where not exists(select 1 from branches where upper(code)=upper(trim(c)));
 if array_length(miss,1)>0 then return jsonb_build_object('fail','أكواد مش موجودة: '||array_to_string(miss,' '),'missing',to_jsonb(miss)); end if;
 update branches set area_id=null where area_id=p_id;
 update branches set area_id=p_id where upper(code)=any(select upper(trim(c)) from unnest(p_codes) c);
 return jsonb_build_object('ok',true); end $$;
create function app_reset_pin(p_token text, p_id uuid) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
begin perform _admin(p_token); update staff set pin_hash=null where id=p_id; delete from sessions where staff_id=p_id; return jsonb_build_object('ok',true); end $$;


create function _actor(s sessions) returns text language sql security definer set search_path=public,extensions as $$ select case when s.role='admin' then 'الأدمن' else (select name from staff where id=s.staff_id) end $$;
create function app_set_status(p_token text, p_status text, p_id uuid default null) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; tid uuid; o text; b uuid; st staff; br text;
begin s:=_sess(p_token);
 if p_status not in ('On','Off') then return jsonb_build_object('fail','حالة غلط'); end if;
 if s.role='staff' then
   tid:=s.staff_id;
   if p_id is not null and p_id<>tid then select branch_id into b from staff where id=p_id; if b is distinct from (select branch_id from staff where id=tid) then raise exception 'auth'; end if; tid:=p_id; end if;
 else tid:=p_id; if tid is null then return jsonb_build_object('fail','حدد الموظف'); end if; end if;
 select * into st from staff where id=tid; if not found then return jsonb_build_object('fail','مش موجود'); end if;
 if st.status=p_status then return jsonb_build_object('ok',true,'same',true); end if;
 update staff set status=p_status,updated_at=now() where id=tid;
 select name into br from branches where id=st.branch_id;
 insert into act_log(actor,action,name,phone,branch,status,undo) values(_actor(s),'status',st.name,st.phone,br,p_status,jsonb_build_object('id',tid,'status',st.status));
 return jsonb_build_object('ok',true);
end $$;
create function app_add_branch(p_token text, p_name text, p_code text default null) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; c text; begin s:=_sess(p_token); perform _admin(p_token);
 c:=upper(trim(coalesce(p_code,''))); if c='' then c:='S'||lpad(((select coalesce(max(nullif(regexp_replace(code,'\D','','g'),'')::int),0)+1 from branches))::text,3,'0'); end if;
 insert into branches(code,name) values(c,trim(p_name));
 insert into act_log(actor,action,name,branch) values(_actor(s),'addbranch',trim(p_name),c); return jsonb_build_object('ok',true);
 exception when unique_violation then return jsonb_build_object('fail','الكود موجود'); end $$;
create function app_delete_branch(p_token text, p_id uuid) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; b branches; n int; begin s:=_sess(p_token); perform _admin(p_token);
 select * into b from branches where id=p_id; if not found then return jsonb_build_object('fail','مش موجود'); end if;
 select count(*) into n from staff where branch_id=p_id; delete from branches where id=p_id;
 insert into act_log(actor,action,name,branch,n) values(_actor(s),'delbranch',b.name,b.code,n); return jsonb_build_object('ok',true); end $$;
create function app_add_staff(p_token text, p_name text, p_phone text, p_branch_id uuid) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; br text; sid uuid; begin s:=_sess(p_token);
 if s.role='staff' and (select branch_id from staff where id=s.staff_id) is distinct from p_branch_id then raise exception 'auth'; end if;
 if length(trim(coalesce(p_name,'')))<2 or length(_norm(p_phone))<8 then return jsonb_build_object('fail','الاسم أو الرقم مش مظبوط'); end if;
 select name into br from branches where id=p_branch_id;
 insert into staff(name,phone,branch_id) values(trim(p_name),_norm(p_phone),p_branch_id) returning id into sid;
 insert into act_log(actor,action,name,phone,branch,undo) values(_actor(s),'add',trim(p_name),_norm(p_phone),br,jsonb_build_object('id',sid)); return jsonb_build_object('ok',true);
 exception when unique_violation then return jsonb_build_object('fail','الرقم موجود'); end $$;
create function app_delete_staff(p_token text, p_id uuid) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; st staff; br text; begin s:=_sess(p_token);
 select * into st from staff where id=p_id; if not found then return jsonb_build_object('fail','مش موجود'); end if;
 if s.role='staff' and (select branch_id from staff where id=s.staff_id) is distinct from st.branch_id then raise exception 'auth'; end if;
 select name into br from branches where id=st.branch_id; delete from staff where id=p_id;
 insert into act_log(actor,action,name,phone,branch,undo) values(_actor(s),'delete',st.name,st.phone,br,to_jsonb(st)); return jsonb_build_object('ok',true); end $$;
create function app_edit_staff(p_token text, p_id uuid, p_name text, p_phone text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s sessions; st staff; br text; begin s:=_sess(p_token);
 select * into st from staff where id=p_id; if not found then return jsonb_build_object('fail','مش موجود'); end if;
 if s.role='staff' and (select branch_id from staff where id=s.staff_id) is distinct from st.branch_id then raise exception 'auth'; end if;
 if length(trim(coalesce(p_name,'')))<2 or length(_norm(p_phone))<8 then return jsonb_build_object('fail','الاسم أو الرقم مش مظبوط'); end if;
 update staff set name=trim(p_name),phone=_norm(p_phone) where id=p_id; select name into br from branches where id=st.branch_id;
 insert into act_log(actor,action,name,phone,branch,old_name,old_phone,undo) values(_actor(s),'edit',trim(p_name),_norm(p_phone),br,st.name,st.phone,jsonb_build_object('id',p_id,'name',st.name,'phone',st.phone)); return jsonb_build_object('ok',true);
 exception when unique_violation then return jsonb_build_object('fail','الرقم موجود'); end $$;
create function app_log(p_token text, p_before bigint default null, p_limit int default 50) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare rows jsonb; m boolean; begin perform _admin(p_token);
 with q as (select * from act_log where (at at time zone 'Africa/Cairo')::date=(now() at time zone 'Africa/Cairo')::date and (p_before is null or id<p_before) order by id desc limit p_limit+1),
 l as (select * from q order by id desc limit p_limit)
 select coalesce(jsonb_agg(jsonb_build_object('id',id,'t',at,'actor',actor,'action',action,'name',name,'phone',phone,'branch',branch,'status',status,'old_name',old_name,'old_phone',old_phone,'n',n,'undone',undone or undo is null) order by id desc),'[]'), (select count(*)>p_limit from q) into rows,m from l;
 return jsonb_build_object('rows',rows,'more',m); end $$;
create function app_undo(p_token text, p_log_id bigint) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare l act_log; begin perform _admin(p_token);
 select * into l from act_log where id=p_log_id; if not found or l.undone or l.undo is null then return jsonb_build_object('fail','مينفعش التراجع'); end if;
 if l.action='status' then update staff set status=l.undo->>'status' where id=(l.undo->>'id')::uuid;
 elsif l.action='add' then delete from staff where id=(l.undo->>'id')::uuid;
 elsif l.action='edit' then update staff set name=l.undo->>'name',phone=l.undo->>'phone' where id=(l.undo->>'id')::uuid;
 elsif l.action='delete' then insert into staff select * from jsonb_populate_record(null::staff,l.undo);
 else return jsonb_build_object('fail','مينفعش التراجع'); end if;
 update act_log set undone=true where id=p_log_id; return jsonb_build_object('ok',true);
 exception when others then return jsonb_build_object('fail','مينفعش التراجع دلوقتي'); end $$;
create function app_export(p_token text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
begin perform _admin(p_token); return coalesce((select jsonb_agg(jsonb_build_object('name',s.name,'branch',b.name,'code',b.code,'phone',s.phone,'status',s.status) order by b.code,s.name) from staff s join branches b on b.id=s.branch_id),'[]'); end $$;
-- rows: [{name,phone,branch,code}]; creates missing branches by code; staff upserted by phone
create function app_import(p_token text, p_rows jsonb, p_replace boolean default false) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare r jsonb; bid uuid; n int:=0; begin perform _admin(p_token);
 for r in select * from jsonb_array_elements(p_rows) loop
  continue when length(trim(coalesce(r->>'code','')))=0;
  insert into branches(code,name) values(upper(trim(r->>'code')),coalesce(nullif(trim(r->>'branch'),''),upper(trim(r->>'code')))) on conflict(code) do update set name=excluded.name returning id into bid;
  if length(_norm(r->>'phone'))>=8 and length(trim(coalesce(r->>'name','')))>=2 then
   insert into staff(name,phone,branch_id) values(trim(r->>'name'),_norm(r->>'phone'),bid) on conflict(phone) do update set name=excluded.name,branch_id=excluded.branch_id; n:=n+1; end if;
 end loop;
 if p_replace then delete from staff where _norm(phone)<>all(select _norm(x->>'phone') from jsonb_array_elements(p_rows) x); end if;
 return jsonb_build_object('ok',true,'n',n); end $$;
revoke execute on function _actor(sessions) from public;


-- one-time admin setup: works only while no admin password exists
create function app_setup_admin(p_pass text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
begin
 if exists(select 1 from admin_cfg where pass_hash is not null) then return jsonb_build_object('fail','already'); end if;
 if length(coalesce(p_pass,''))<10 then return jsonb_build_object('fail','short'); end if;
 delete from admin_cfg; insert into admin_cfg(id,pass_hash) values(1,crypt(p_pass,gen_salt('bf'))); return jsonb_build_object('ok',true); end $$;
create function app_keepalive() returns jsonb language sql security definer set search_path=public,extensions as $$ select jsonb_build_object('ok',true,'n',(select count(*) from branches)) $$;

-- lock down: tables unreachable; helpers private; only app_* RPCs callable with the public key
revoke all on all tables in schema public from anon, authenticated, public;
revoke all on all sequences in schema public from anon, authenticated, public;
revoke execute on all functions in schema public from public, anon, authenticated;
do $$ declare f record; begin
 for f in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname like 'app\_%' loop
  execute format('grant execute on function %s to anon, authenticated', f.sig);
 end loop; end $$;
