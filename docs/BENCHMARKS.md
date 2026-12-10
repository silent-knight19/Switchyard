# Synthetic Experiments — Not Switchyard Release Benchmarks

**Acceptance status:** SW-4.8.1–SW-4.8.3 remain open. These historical outputs measure isolated Node.js components, not the actual Switchyard Gateway. They must not be used as application performance or financial-correctness evidence.

## Environment
- **Commit:** `9118d57` (base `swarm/phase-4.7`)
- **OS / Hardware:** macOS, Apple M4 (10 CPUs), 16 GiB RAM
- **Runtime:** Node.js `v26.13.1`
- **Commands:**
  - `node bench/streaming-overhead.ts`
  - `node bench/budget-concurrency.ts`
  - `node bench/slow-client.ts`

## Results

### 1. Temporary HTTP Proxy Experiment (`bench/streaming-overhead.ts`)
- **Raw Output:** `bench/results/streaming-overhead.json`
- **Fixture:** 50 iterations, 5-chunk SSE stream (2ms chunk interval)
- **Measured:**
  - Direct TTFT: p50 `2.793 ms`, p95 `3.543 ms`, p99 `16.912 ms`
  - Temporary proxy TTFT: p50 `3.276 ms`, p95 `4.166 ms`, p99 `5.748 ms`
  - TTFT Overhead: p50 `+0.483 ms`, p95 `+0.623 ms`
  - Total Latency Overhead: p50 `+0.52 ms`, p95 `+0.122 ms`

### 2. In-Memory Counter Experiment (`bench/budget-concurrency.ts`)
- **Raw Output:** `bench/results/budget-concurrency.json`
- **Fixture:** 10, 50, 100 concurrent requests against `100,000` microdollar budget (`5,000` microdollars/request)
- **Measured:**
  - Concurrency 10: 10 admitted, 0 rejected, `50,000` remaining, `accountingEquationValid: true` (`0.024 ms`)
  - Concurrency 50: 20 admitted, 30 rejected, `0` remaining, `accountingEquationValid: true` (`0.013 ms`)
  - Concurrency 100: 20 admitted, 80 rejected, `0` remaining, `accountingEquationValid: true` (`0.259 ms`)

### 3. Standalone PassThrough Experiment (`bench/slow-client.ts`)
- **Raw Output:** `bench/results/slow-client.json`
- **Fixture:** Fast producer (100 x 512B chunks) into slow consumer (2ms/chunk, cancels at 25 chunks, `highWaterMark: 1024`)
- **Measured:**
  - `chunksWritten`: 27, `chunksConsumed`: 25, `backpressurePauses`: 13
  - `cancelledOnDownstreamClose`: `true`
  - RSS: `79.02 MB` -> `80.3 MB`
  - Event-loop delay: p50 `10.404 ms`, p95 `10.674 ms`, p99 `10.674 ms`

## Limitations
- Benchmarks run in-process on localhost (`127.0.0.1`) using deterministic synthetic streams/workloads rather than the Gateway's actual admission, PostgreSQL/Redis accounting, provider dispatch, or HTTP streaming lifecycle.
