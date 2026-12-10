import { EventEmitter } from 'node:events';
import { describe, expect, it, vi } from 'vitest';
import {
  AttemptDeadlineElapsedError,
  GatewayFencedError,
  HeartbeatFencingManager,
  assertPreDispatchEligible,
} from './heartbeat-fencing.js';

class MockStartupClient extends EventEmitter {
  public queryImpl: (sql: string) => Promise<unknown> = async () => ({ rows: [{ '?column?': 1 }] });

  public async query(sql: string): Promise<unknown> {
    return this.queryImpl(sql);
  }
}

describe('heartbeat-fencing (SW-2.2.4)', () => {
  it('fences, aborts active streams, and invokes onFenced when heartbeat query fails', async () => {
    const client = new MockStartupClient();
    client.queryImpl = async () => {
      throw new Error('connection terminated');
    };

    const onFenced = vi.fn();
    const manager = new HeartbeatFencingManager({ client, onFenced });
    const streamController = new AbortController();
    manager.registerActiveStream(streamController);

    const ok = await manager.runHeartbeatTick();

    expect(ok).toBe(false);
    expect(manager.isFenced()).toBe(true);
    expect(manager.getFencedReason()).toContain('connection terminated');
    expect(streamController.signal.aborted).toBe(true);
    expect(onFenced).toHaveBeenCalledTimes(1);
  });

  it('fences when heartbeat query exceeds bounded timeout', async () => {
    const client = new MockStartupClient();
    client.queryImpl = () => new Promise(() => {});

    const manager = new HeartbeatFencingManager({ client, timeoutMs: 20 });
    const ok = await manager.runHeartbeatTick();

    expect(ok).toBe(false);
    expect(manager.isFenced()).toBe(true);
    expect(manager.getFencedReason()).toContain('timed out');
  });

  it('fences immediately on client error or end events', () => {
    const client = new MockStartupClient();
    const onFenced = vi.fn();
    const manager = new HeartbeatFencingManager({ client, onFenced });
    manager.start();

    client.emit('end');

    expect(manager.isFenced()).toBe(true);
    expect(onFenced).toHaveBeenCalledTimes(1);
    manager.stop();
  });

  it('rejects new stream registrations once fenced', () => {
    const client = new MockStartupClient();
    const manager = new HeartbeatFencingManager({ client });
    manager.triggerFence('manual fence');

    const controller = new AbortController();
    manager.registerActiveStream(controller);

    expect(controller.signal.aborted).toBe(true);
  });

  it('enforces pre-dispatch fencing and hard deadline checks', () => {
    const client = new MockStartupClient();
    const manager = new HeartbeatFencingManager({ client });
    const now = new Date('2026-12-10T12:00:00.000Z');
    const future = new Date('2026-12-10T12:00:05.000Z');
    const past = new Date('2026-12-10T11:59:59.000Z');

    expect(() =>
      assertPreDispatchEligible({ fencing: manager, hardDeadlineAt: future, now }),
    ).not.toThrow();

    expect(() =>
      assertPreDispatchEligible({ fencing: manager, hardDeadlineAt: past, now }),
    ).toThrow(AttemptDeadlineElapsedError);

    manager.triggerFence('lost lock');
    expect(() =>
      assertPreDispatchEligible({ fencing: manager, hardDeadlineAt: future, now }),
    ).toThrow(GatewayFencedError);
  });
});
