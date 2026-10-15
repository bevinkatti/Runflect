"use client";

import { useCallback, useEffect, useState } from "react";

export type RemoteState<T> = { data: T | null; error: string | null; loading: boolean; refresh: () => void };

export function useRemote<T>(loader: () => Promise<T>): RemoteState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [version, setVersion] = useState(0);
  const refresh = useCallback(() => setVersion((value) => value + 1), []);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setError(null);
    loader().then((value) => {
      if (current) setData(value);
    }).catch((reason: unknown) => {
      if (current) setError(reason instanceof Error ? reason.message : "The local request failed.");
    }).finally(() => {
      if (current) setLoading(false);
    });
    return () => { current = false; };
  }, [loader, version]);

  return { data, error, loading, refresh };
}
