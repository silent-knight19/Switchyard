-- SW-2.2.2: initialize the singleton for fresh and upgraded databases.
-- Preserve any epoch that already exists.
SET ROLE gateway_owner;

INSERT INTO public.gateway_control (id, gateway_epoch, updated_at)
VALUES (1, 0, clock_timestamp())
ON CONFLICT (id) DO NOTHING;

RESET ROLE;
