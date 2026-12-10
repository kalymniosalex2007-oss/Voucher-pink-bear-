-- Pink Bear Digital Gift Cards – τρέξ' το ΜΕΤΑ το 001_loyalty.sql
create table public.gift_cards(
 id uuid primary key default gen_random_uuid(),
 code text not null unique,
 initial_cents int not null check(initial_cents between 100 and 50000),
 recipient text check(char_length(recipient)<=60),
 message text check(char_length(message)<=300),
 created_by uuid references auth.users(id),
 created_at timestamptz not null default now(),
 voided_at timestamptz, void_reason text);
create table public.gift_card_txns(
 id uuid primary key default gen_random_uuid(),
 card_id uuid not null references public.gift_cards(id) on delete cascade,
 amount_cents int not null check(amount_cents>0),
 note text,
 created_by uuid references auth.users(id),
 created_at timestamptz not null default now());
create index gift_txn_card_idx on public.gift_card_txns(card_id);
create view public.gift_card_balances with (security_invoker=true) as
select g.id,g.code,g.initial_cents,g.recipient,g.message,g.created_at,g.voided_at,g.void_reason,
 (g.initial_cents - coalesce(sum(t.amount_cents),0))::int as balance_cents
from public.gift_cards g left join public.gift_card_txns t on t.card_id=g.id group by g.id;

revoke all on public.gift_cards,public.gift_card_txns,public.gift_card_balances from anon,authenticated;
grant select on public.gift_cards,public.gift_card_txns,public.gift_card_balances to authenticated;
alter table public.gift_cards enable row level security;
alter table public.gift_card_txns enable row level security;
create policy gift_read on public.gift_cards for select to authenticated using(public.is_admin());
create policy gifttx_read on public.gift_card_txns for select to authenticated using(public.is_admin());

-- Δημόσιος έλεγχος υπολοίπου: μόνο με τον κωδικό (τυχαίος, 48 bit)
create function public.gift_balance(p_code text)
returns table(balance_cents int, initial_cents int, recipient text, message text, voided boolean)
language sql stable security definer set search_path=public as $$
 select (g.initial_cents - coalesce((select sum(t.amount_cents) from public.gift_card_txns t where t.card_id=g.id),0))::int,
  g.initial_cents,g.recipient,g.message,g.voided_at is not null
 from public.gift_cards g where g.code=upper(btrim(p_code)) $$;

create function public.admin_issue_gift(p_cents int,p_recipient text default null,p_message text default null)
returns text language plpgsql security definer set search_path=public as $$
declare c text; tries int:=0; gid uuid;
begin
 if not public.is_admin() then raise exception 'Δεν επιτρέπεται' using errcode='42501'; end if;
 if p_cents is null or p_cents<100 or p_cents>50000 then raise exception 'Ποσό από 1 έως 500 ευρώ'; end if;
 loop
  c:='GC-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,4))||'-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,4))||'-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,4));
  begin
   insert into public.gift_cards(code,initial_cents,recipient,message,created_by)
   values(c,p_cents,nullif(left(btrim(coalesce(p_recipient,'')),60),''),nullif(left(btrim(coalesce(p_message,'')),300),''),auth.uid()) returning id into gid;
   exit;
  exception when unique_violation then tries:=tries+1; if tries>5 then raise; end if;
  end;
 end loop;
 perform public._log('gift_issue',null,jsonb_build_object('card',gid,'code',c,'cents',p_cents));
 return c;
end$$;

create function public.admin_redeem_gift(p_code text,p_cents int,p_note text default null)
returns int language plpgsql security definer set search_path=public as $$
declare g public.gift_cards; bal int;
begin
 if not public.is_admin() then raise exception 'Δεν επιτρέπεται' using errcode='42501'; end if;
 if p_cents is null or p_cents<=0 then raise exception 'Μη έγκυρο ποσό'; end if;
 select * into g from public.gift_cards where code=upper(btrim(p_code)) for update;
 if not found then raise exception 'Δεν βρέθηκε δωροκάρτα'; end if;
 if g.voided_at is not null then raise exception 'Η δωροκάρτα έχει ακυρωθεί'; end if;
 select g.initial_cents-coalesce(sum(amount_cents),0) into bal from public.gift_card_txns where card_id=g.id;
 if p_cents>bal then raise exception 'Το υπόλοιπο (% λεπτά) δεν επαρκεί',bal; end if;
 insert into public.gift_card_txns(card_id,amount_cents,note,created_by) values(g.id,p_cents,p_note,auth.uid());
 perform public._log('gift_redeem',null,jsonb_build_object('code',g.code,'cents',p_cents,'balance_before',bal,'note',p_note));
 return bal-p_cents;
end$$;

create function public.admin_void_gift(p_code text,p_reason text)
returns void language plpgsql security definer set search_path=public as $$
begin
 if not public.is_admin() then raise exception 'Δεν επιτρέπεται' using errcode='42501'; end if;
 if char_length(btrim(coalesce(p_reason,'')))<3 then raise exception 'Απαιτείται αιτία'; end if;
 update public.gift_cards set voided_at=now(),void_reason=btrim(p_reason) where code=upper(btrim(p_code)) and voided_at is null;
 if not found then raise exception 'Δεν βρέθηκε ενεργή δωροκάρτα'; end if;
 perform public._log('gift_void',null,jsonb_build_object('code',upper(btrim(p_code)),'reason',p_reason));
end$$;

revoke execute on function public.gift_balance(text),public.admin_issue_gift(int,text,text),public.admin_redeem_gift(text,int,text),public.admin_void_gift(text,text) from public,anon,authenticated;
grant execute on function public.gift_balance(text) to anon,authenticated;
grant execute on function public.admin_issue_gift(int,text,text),public.admin_redeem_gift(text,int,text),public.admin_void_gift(text,text) to authenticated;
