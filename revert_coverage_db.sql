CREATE OR REPLACE FUNCTION public.app_data(p_token text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public', 'extensions'
AS $function$
declare s sessions;
begin s:=_sess(p_token);
 return jsonb_build_object(
  'me',jsonb_build_object('role',s.role,'id',coalesce(s.staff_id,s.mgr_id),'name',case when s.role='manager' then (select 'مستر '||coalesce(mc.label,m.name) from managers m left join manager_codes mc on mc.code=m.branch_code where m.id=s.mgr_id) end),
  'branches',coalesce((select jsonb_agg(jsonb_build_object('id',id,'code',code,'name',name,'areaId',area_id) order by code) from branches),'[]'),
  'staff',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'phone',phone,'status',status,'branchId',branch_id)) from staff),'[]'),
  'areas',coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name) order by sort,name) from areas),'[]'));
end $function$
;
CREATE OR REPLACE FUNCTION public.app_ver(p_token text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public', 'extensions'
AS $function$
declare s sessions; v text;
begin s:=_sess(p_token);
 select md5(
  coalesce((select string_agg(id::text||'~'||coalesce(name,'')||'~'||coalesce(phone,'')||'~'||coalesce(status,'')||'~'||coalesce(branch_id::text,''),',' order by id) from staff),'')||'|'||
  coalesce((select string_agg(id::text||'~'||coalesce(code,'')||'~'||coalesce(name,'')||'~'||coalesce(area_id::text,''),',' order by id) from branches),'')||'|'||
  coalesce((select string_agg(id::text||'~'||coalesce(name,'')||'~'||coalesce(sort,0)::text,',' order by id) from areas),'')) into v;
 return jsonb_build_object('v',v);
end $function$
;
drop function if exists app_add_coverage(text,uuid,uuid,uuid,text);
drop function if exists app_del_coverage(text,uuid);
drop table if exists coverage;
drop function if exists _cov_cut();
