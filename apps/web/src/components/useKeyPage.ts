'use client';

import { useCallback, useEffect, useState } from 'react';
import { ApiClientError, type KeyPage } from '../lib/types';
import { useAuth } from './AuthProvider';

export function useKeyPage<T>(fetchPage: (cursor?: string) => Promise<KeyPage<T>>) {
  const { markSessionExpired } = useAuth();
  const [items, setItems] = useState<T[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const load = useCallback(
    async (cursor?: string) => {
      setLoading(true);
      setError('');
      try {
        const result = await fetchPage(cursor);
        setItems((current) => (cursor ? [...current, ...result.items] : result.items));
        setNextCursor(result.nextCursor);
      } catch (cause) {
        if (cause instanceof ApiClientError && cause.code === 'UNAUTHORIZED') markSessionExpired();
        else setError(cause instanceof Error ? cause.message : 'Unable to load keys.');
      } finally {
        setLoading(false);
      }
    },
    [fetchPage, markSessionExpired],
  );

  useEffect(() => {
    void load();
  }, [load]);
  return { items, nextCursor, loading, error, load };
}
