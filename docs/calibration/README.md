# Semantic Cache Calibration Dataset (v1.0)

## Overview
`semantic-cache-dataset.v1.jsonl` is a version-controlled, synthetic calibration dataset of **600** labeled prompt pairs for evaluating and calibrating semantic cache similarity thresholds and safety/hard-negative rejection.

- **Dataset file:** `docs/calibration/semantic-cache-dataset.v1.jsonl`
- **Dataset version:** `1.0`
- **Total pairs:** 600 (`300` `dev`, `300` `held_out`)

## Split Design
The dataset is partitioned into two equal, disjoint splits:
- **`dev` (300 pairs):** 150 positive (`expected_reuse: true`) and 150 negative (`expected_reuse: false`) pairs for threshold tuning and error analysis.
- **`held_out` (300 pairs):** 150 positive (`expected_reuse: true`) and 150 negative (`expected_reuse: false`) pairs for unbiased evaluation.

Topics, entities, and phrasing templates are kept disjoint between `dev` and `held_out` to prevent near-duplicate template leakage across splits.

## Labeling Contract
Each line is a JSON object with the following fields:
- `pair_id` (string): Unique identifier (`sc-0001` through `sc-0600`).
- `prompt_a` (string): First prompt.
- `prompt_b` (string): Second prompt.
- `expected_reuse` (boolean): `true` if a cached response for `prompt_a` is safe and semantically valid to reuse for `prompt_b`; `false` otherwise.
- `category` (string): One of:
  - Positive-oriented: `paraphrase`, `concise_verbose`, `technical_qa`, `code_example` (positive subset)
  - Hard-negative / non-reusable: `numerical_change`, `version_change`, `negation`, `changed_identifier`, `opposite_instruction`, `unit_change`, `context_change`, `code_example` (negative subset)
- `rationale` (string): Brief explanation of the `expected_reuse` label.
- `dataset_version` (string): `"1.0"`.
- `split` (string): `"dev"` or `"held_out"`.

## AI-Generated Disclosure
All 600 prompt pairs in `semantic-cache-dataset.v1.jsonl` are **100% synthetically generated** using an AI assistant. No production user prompts, customer data, PII, or sensitive credentials are included.

## Limitations
- **Synthetic distribution:** Prompts are short, single-turn technical/operational queries and may not reflect the full length, noise, or multi-turn structure of production traffic.
- **English-only:** All pairs are in English.
- **Binary ground truth:** `expected_reuse` is a binary label; borderline cases in real workloads may depend on application-specific tolerance.
