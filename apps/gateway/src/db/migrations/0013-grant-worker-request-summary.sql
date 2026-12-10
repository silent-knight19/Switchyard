-- SW-2.7.4: stale-request recovery can write the three derived attempt summaries.
SET ROLE gateway_owner;

GRANT UPDATE (attempt_count, final_provider, final_model)
  ON public.gateway_requests TO gateway_worker;

RESET ROLE;
