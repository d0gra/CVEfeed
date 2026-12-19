-- Changing an account's plan from the admin page failed with "permission
-- denied for table users": set_account_plan checks the account exists in
-- auth.users and copies its email from there, but it ran as the caller
-- (service_role), which cannot read auth.users.
--
-- Run it as its owner instead. Only service_role may execute it (see
-- 20261220120000_plan_logic.sql), and its search_path is already empty, so
-- this widens nothing an outside caller can reach.

alter function public.set_account_plan(uuid, text, text, text) security definer;

revoke all on function public.set_account_plan(uuid, text, text, text) from public, anon, authenticated;
grant execute on function public.set_account_plan(uuid, text, text, text) to service_role;
