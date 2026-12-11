# Semantic Cache Calibration & Evaluation (SW-5.3.2)

## Overview

This report records the offline calibration and evaluation of Switchyard's semantic cache matching pipeline (`EmbeddingPool` with `Xenova/all-MiniLM-L6-v2` ONNX + `passesHardNegativeGuards`) against [semantic-cache-dataset.v1.jsonl](file:///Users/silentknight/Switchyard/docs/calibration/semantic-cache-dataset.v1.jsonl) using [calibrate-semantic-cache.ts](file:///Users/silentknight/Switchyard/scripts/calibrate-semantic-cache.ts).

- **Dataset**: 600 pairs total (`dev`: 300 pairs [150 positive, 150 negative]; `held_out`: 300 pairs [150 positive, 150 negative])
- **Model**: `Xenova/all-MiniLM-L6-v2` (ONNX via `EmbeddingPool`, `workerCount: 2`)
- **Command**: `node scripts/calibrate-semantic-cache.ts`

## Dev Split Threshold Sweep & Frozen Threshold

Candidate cosine similarity thresholds from `0.80` to `0.98` (step `0.01`) were evaluated on `dev` (300 pairs), where a pair is predicted reusable iff `passesHardNegativeGuards(prompt_a, prompt_b) && cosineSimilarity >= threshold`.

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.80 | 55 | 46 | 104 | 95 | 0.5446 | 0.3667 | 0.4382 | 0.3067 |
| 0.85 | 32 | 39 | 111 | 118 | 0.4507 | 0.2133 | 0.2896 | 0.2600 |
| 0.90 | 9 | 26 | 124 | 141 | 0.2571 | 0.0600 | 0.0973 | 0.1733 |
| 0.92 | 5 | 15 | 135 | 145 | 0.2500 | 0.0333 | 0.0588 | 0.1000 |
| 0.95 | 1 | 8 | 142 | 149 | 0.1111 | 0.0067 | 0.0126 | 0.0533 |
| 0.96 | 0 | 6 | 144 | 150 | 0.0000 | 0.0000 | 0.0000 | 0.0400 |
| 0.97 | 0 | 2 | 148 | 150 | 0.0000 | 0.0000 | 0.0000 | 0.0133 |
| **0.98** | **0** | **1** | **149** | **150** | **0.0000** | **0.0000** | **0.0000** | **0.0067** |

**Frozen Threshold**: `0.98` (selected as the most conservative threshold minimizing FPR on `dev`).

## Held-Out Evaluation (at Frozen Threshold `0.98`)

### Confusion Matrix (`held_out`, n = 300)

| | Predicted Reuse (`true`) | Predicted No Reuse (`false`) |
| --- | ---: | ---: |
| **Actual Reuse (`true`)** | **TP = 0** | **FN = 150** |
| **Actual No Reuse (`false`)** | **FP = 1** | **TN = 149** |

### Held-Out Metrics

- **Precision**: `0.0000` (`0 / 1`)
- **Recall**: `0.0000` (`0 / 150`)
- **F1**: `0.0000`
- **False Positive Rate (FPR)**: `0.0067` (`1 / 150`, `0.67%`)

### Hard-Negative Guard Outcomes (`held_out`)

- **Negative pairs (`expected_reuse = false`, n = 150)**:
  - Blocked by `passesHardNegativeGuards`: `74` (`49.3%`)
  - Passed `passesHardNegativeGuards` (evaluated by cosine similarity): `76` (`50.7%`)
- **Positive pairs (`expected_reuse = true`, n = 150)**:
  - Falsely blocked by `passesHardNegativeGuards`: `20` (`13.3%`)

## Embedding Latency

Measured across `1,200` unique prompts embedded via `EmbeddingPool` (`workerCount: 2`):

- **Min**: `1.155 ms`
- **Mean**: `2.233 ms`
- **p50**: `1.916 ms`
- **p95**: `5.341 ms`
- **p99**: `7.699 ms`
- **Max**: `8.382 ms`

## Recommendation

**Semantic cache serving MUST remain disabled** (`SEMANTIC_CACHE_ENABLED=false` / shadow-only) pending project-owner approval.

1. At the most conservative threshold (`0.98`), `Xenova/all-MiniLM-L6-v2` + `passesHardNegativeGuards` achieves **0% recall** (`TP = 0`) on `held_out` while still incurring **1 false positive** (`FPR = 0.67%`).
2. Lowering the threshold to recover recall (e.g., `0.80`) increases `FPR` to `30.67%` on `dev`, which is unacceptable for production response reuse.
3. Embedding latency is fast (`p50 = 1.916 ms`, `p95 = 5.341 ms`), so the bottleneck is **semantic discrimination quality**, not compute latency.
