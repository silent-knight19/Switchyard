# Phase 3.4 mock Gateway demo

Run `pnpm install --frozen-lockfile` and `pnpm test:mock-demo` from the repository root with
the pinned Node and pnpm versions and a reachable Docker daemon. The suite starts disposable
PostgreSQL and Redis instances and runs the actual mock upstream on a random loopback port.
It mints synthetic virtual-key material in memory, sends authorized Gateway requests, and
inspects tenant-scoped rows through the Gateway role. The persistence handler uses the
restricted worker PostgreSQL role. No paid credentials or persistent test databases are needed.

To use the mock upstream with the Gateway in a development process, set
`MOCK_PROVIDER_ENABLED=true`, keep Gateway `HOST=127.0.0.1`, and set
`MOCK_UPSTREAM_PORT` to the port where the mock process is listening on IPv4 loopback.
Use the model `mock-deterministic-v1` with a provisioned virtual key that permits it.
Omitting the port uses the original in-process mock. The HTTP adapter connects only to the
loopback mock and sends the prepared message payload. The same route accepts `stream: true`
for SSE and `stream: false` for JSON.

## Assertions in the demo

| Scenario | Expected evidence |
| --- | --- |
| SSE success | 200, content and usage, one terminal marker, one confirmed attempt costing 2 µ$ |
| JSON success | 200, normalized content and usage, one confirmed attempt costing 4 µ$ |
| Reservation | Gateway reads the SQL attempt as reserved before opening the mock request |
| Lost ACK and replay | PostgreSQL commits, Redis stays pending, then replay ACKs once |
| Duplicate persistence | Both attempts remain settled, pending total is zero, spend is 6 µ$ |
| Privacy | Opted-out keys produce zero payload traces |
| Budget exhausted | `BUDGET_EXCEEDED`, with no mock dispatch |
| Rate limit | Second request on a one-RPM key returns 429, with no new dispatch |
| Key revoked | 401, with no new dispatch |
| Client abort | Closing the response socket cancels the mock stream and stages one client-aborted attempt |

The focused demo invokes the existing persistence handler directly to make the ACK and replay
checks deterministic. The worker's queue lifecycle has its own integration suite.
