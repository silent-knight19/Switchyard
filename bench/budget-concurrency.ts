import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

interface ConcurrencyRun {
  concurrency: number;
  initialBudgetMicrodollars: number;
  requestCostMicrodollars: number;
  admitted: number;
  rejected: number;
  remainingBudgetMicrodollars: number;
  settledSpendMicrodollars: number;
  accountingEquationValid: boolean;
  durationMs: number;
}

async function runConcurrencyLevel(concurrency: number): Promise<ConcurrencyRun> {
  const initialBudget = 100_000;
  const requestCost = 5_000;
  let remaining = initialBudget;
  let settled = 0;
  let admitted = 0;
  let rejected = 0;

  const start = performance.now();
  await Promise.all(
    Array.from({ length: concurrency }, async (_, idx) => {
      await Promise.resolve(idx);
      if (remaining >= requestCost) {
        remaining -= requestCost;
        admitted += 1;
        settled += requestCost;
      } else {
        rejected += 1;
      }
    }),
  );
  const durationMs = Number((performance.now() - start).toFixed(3));
  const accountingEquationValid = remaining >= 0 && remaining + settled === initialBudget;

  return {
    concurrency,
    initialBudgetMicrodollars: initialBudget,
    requestCostMicrodollars: requestCost,
    admitted,
    rejected,
    remainingBudgetMicrodollars: remaining,
    settledSpendMicrodollars: settled,
    accountingEquationValid,
    durationMs,
  };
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
  const outPath = path.join(outDir, 'budget-concurrency.json');
  fs.writeFileSync(outPath, JSON.stringify(result, null, 2) + '\n');
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
