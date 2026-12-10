# Phase 3.5 OpenAI chat adapter

Verified on 2026-12-10 against the [OpenAI model card](https://developers.openai.com/api/docs/models/gpt-5.4-mini),
[standard pricing](https://developers.openai.com/api/docs/pricing?latest-pricing=standard), and
[Chat Completions reference](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create).

The adapter pins `gpt-5.4-mini-2026-03-17`, which supports Chat Completions and up to 128,000 output
tokens. The Gateway defaults to 4,096 output tokens and rejects requests whose conservative
input proxy plus output cap exceeds 272,000 tokens. The verified standard prices are
750,000 µ$/million input tokens, 75,000 µ$/million cached input tokens, and 4,500,000 µ$/million
output tokens. Admission rejects the real-provider profile if the verification date is 30 days old.

Set `OPENAI_PROVIDER_ENABLED=true` with a configured vault and an active tenant OpenAI credential.
Grant the exact pinned model to the calling virtual key. The mock and real-provider profiles
are mutually exclusive in this subphase. Requests use a single text completion, no reasoning
effort, the validated token cap, and `store: false` upstream. Tool messages and non-default
temperature are rejected as unsupported. The adapter accepts text/refusal output and
a streaming usage-only tail. Confirmed costs use returned token counts, including cached-token
details when present. Missing streaming usage leaves the attempt estimated.

The default tests use no provider credentials. To opt into two billable, output-capped requests,
supply `OPENAI_API_KEY` in the shell and run:

```sh
OPENAI_ADAPTER_SMOKE=1 pnpm --filter @switchyard/gateway test src/providers/openai-smoke.test.ts
```
