import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";

export function useApi<T>(path: string | null, params?: Record<string, unknown>, pollMs?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(!!path);
  const key = JSON.stringify(params ?? {});
  const mounted = useRef(true);

  const load = useCallback(async (quiet = false) => {
    if (!path) return;
    if (!quiet) setLoading(true);
    try {
      const res = await api.get<T>(path, { params: JSON.parse(key) });
      if (mounted.current) { setData(res.data); setError(null); }
    } catch (e) {
      if (mounted.current) setError(errorMessage(e));
    } finally {
      if (mounted.current) setLoading(false);
    }
  }, [path, key]);

  useEffect(() => {
    mounted.current = true;
    load();
    let t: number | undefined;
    if (pollMs) t = window.setInterval(() => load(true), pollMs);
    return () => { mounted.current = false; if (t) window.clearInterval(t); };
  }, [load, pollMs]);

  return { data, error, loading, reload: load };
}
