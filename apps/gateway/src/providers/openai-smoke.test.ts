import { expect, it } from 'vitest';
import { OPENAI_CHAT_MODEL } from '@switchyard/shared';
import { openAiResponseSource } from './openai-chat.js';
import { forwardProviderStream, readProviderJson } from '../proxy/response-transport.js';

it.skipIf(process.env['OPENAI_ADAPTER_SMOKE'] !== '1')(
  'checks the credentialed OpenAI contract in both modes',
  async () => {
    const secret = process.env['OPENAI_API_KEY'];
    if (!secret) throw new Error('Missing OpenAI smoke credential');
    const open = openAiResponseSource(async () => Buffer.from(secret));
    for (const stream of [false, true]) {
      const signal = AbortSignal.timeout(15_000);
      const response = await open(
        {
          requestId: 'smoke',
          attemptId: 'smoke',
          orgId: 'smoke',
          provider: 'openai',
          model: OPENAI_CHAT_MODEL.modelId,
          hardDeadlineAt: new Date(Date.now() + 15_000),
          signal,
          payload: {
            model: OPENAI_CHAT_MODEL.modelId,
            max_tokens: 16,
            messages: [{ role: 'user', content: 'Reply with the word hello.' }],
          },
        },
        stream,
      );
      if (stream) {
        expect(await forwardProviderStream(response, signal, async () => {})).toBe(true);
      } else {
        expect((await readProviderJson(response, signal)).kind).toBe('completed');
      }
      expect(response.attempt.actualCostMicrodollars).not.toBeNull();
    }
  },
  35_000,
);
