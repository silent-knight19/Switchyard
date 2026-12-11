import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { orgPeriodControlKeys, orgPeriodGenerationKeys } from '../apps/gateway/src/redis/keys.js';
import { MOCK_DETERMINISTIC_MODEL, startBenchGateway } from './harness.js';

interface ConcurrencyRun {
  concurrency: number;
  initialBudgetMicrodollars: number;
  admitted: number;
  rejected: number;
  remainingBudgetMicrodollars: number;
  settledSpendMicrodollars: number;
  accountingEquationValid: boolean;
  durationMs: number;
}

async function runConcurrencyLevel(concurrency: number): Promise<ConcurrencyRun> {
  const initialBudget = 100_000;
  const gw = await startBenchGateway({ initialBudgetMicrodollars: initialBudget });
  let admitted = 0;
  let rejected = 0;

  try {
    const start = performance.now();
    await Promise.all(
      Array.from({ length: concurrency }, async () => {
        const res = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${gw.apiKey}`,
          },
          body: JSON.stringify({
            model: MOCK_DETERMINISTIC_MODEL.modelId,
            stream: false,
            messages: [{ role: 'user', content: 'budget-concurrency' }],
          }),
        });
        await res.arrayBuffer();
        if (res.status === 200) {
          admitted += 1;
        } else {
          rejected += 1;
        }
      }),
    );
    const durationMs = Number((performance.now() - start).toFixed(3));

    const keys = orgPeriodControlKeys(gw.orgId, gw.billingPeriod);
    const activeGen = await gw.redis.get(keys.activeGeneration);
    const genKeys = orgPeriodGenerationKeys(gw.orgId, gw.billingPeriod, activeGen ?? '');
    const settled = Number((await gw.redis.get(genKeys.settledSpend)) ?? '0');
    const reserved = Number((await gw.redis.get(genKeys.resTotal)) ?? '0');
    const remaining = initialBudget - settled - reserved;
    const accountingEquationValid =
      remaining >= 0 && remaining + settled + reserved === initialBudget;

    return {
      concurrency,
      initialBudgetMicrodollars: initialBudget,
      admitted,
      rejected,
      remainingBudgetMicrodollars: remaining,
      settledSpendMicrodollars: settled,
      accountingEquationValid,
      durationMs,
    };
  } finally {
    await gw.cleanup();
  }
}

async function main() {
  const levels = [10, 50, 100];
  const runs: ConcurrencyRun[] = [];
  for (const level of levels) {
    runs.push(await runConcurrencyLevel(level));
  }

  const result = {
    benchmark: 'SW-4.8.2-budget-concurrency',
    timestamp: new Date().toISOString(),
    runs,
  };

  const outDir = path.join(process.cwd(), 'bench', 'results');
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(
    path.join(outDir, 'budget-concurrency.json'),
    JSON.stringify(result, null, 2) + '\n',
  );
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
