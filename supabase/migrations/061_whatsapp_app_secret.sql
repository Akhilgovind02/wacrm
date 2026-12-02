-- ============================================================
-- 061_whatsapp_app_secret
--
-- Lets each account store the App Secret of its own Meta App, so a
-- tester can connect a number that lives under their own Meta App
-- without the operator adding that secret to META_APP_SECRET.
--
-- The webhook still checks META_APP_SECRET first. Only when that fails
-- does it read the phone_number_id from the payload, load this column
-- for every number in it, and accept the request only if the signature
-- matches each of those accounts' secrets.
--
-- Stored encrypted with ENCRYPTION_KEY (AES-256-GCM), same as
-- access_token. Nullable: accounts on the operator's app leave it empty.
--
-- Idempotent, safe to re-run.
-- ============================================================

alter table public.whatsapp_config
  add column if not exists app_secret text;

comment on column public.whatsapp_config.app_secret is
  'Encrypted Meta App Secret for this account''s own Meta App. Used only to verify webhook signatures when META_APP_SECRET does not match.';
