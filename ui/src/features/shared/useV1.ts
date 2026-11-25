import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react"
import { isAborted, toV1Error, type V1Error } from "@/lib/v1/errors"

export interface Query<T> {
  data: T | null
  error: V1Error | null
  /** True while the request for the current key is in flight (previous data for the same key stays visible). */
  loading: boolean
  reload: () => void
}

/**
 * Fetch keyed by `key`; aborts the previous request when the key changes or the component unmounts, and
 * ignores late answers for an old key (no stale data races). `key = null` skips fetching.
 */
export function useV1Query<T>(key: string | null, fn: (signal: AbortSignal) => Promise<T>): Query<T> {
  const fnRef = useRef(fn)
  useLayoutEffect(() => {
    fnRef.current = fn
  })
  const [n, setN] = useState(0)
  const full = key === null ? null : `${key}#${n}`
  const [res, setRes] = useState<{ key: string; base: string; data: T | null; error: V1Error | null } | null>(null)

  useEffect(() => {
    if (full === null || key === null) return
    const ac = new AbortController()
    fnRef.current(ac.signal).then(
      (data) => setRes({ key: full, base: key, data, error: null }),
      (e) => {
        if (!isAborted(e)) setRes({ key: full, base: key, data: null, error: toV1Error(e) })
      },
    )
    return () => ac.abort()
  }, [full, key])

  const reload = useCallback(() => setN((x) => x + 1), [])
  const current = res !== null && full !== null && res.key === full
  return {
    // A reload keeps showing the previous data for the same key; a different key never shows old data.
    data: res !== null && res.base === key ? res.data : null,
    error: current ? res.error : null,
    loading: full !== null && !current,
    reload,
  }
}

/** Runs a user action, tracking busy/error. Resolves with the result, or undefined on failure. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<V1Error | null>(null)
  const run = useCallback(async <R,>(fn: () => Promise<R>): Promise<R | undefined> => {
    setBusy(true)
    setError(null)
    try {
      return await fn()
    } catch (e) {
      if (!isAborted(e)) setError(toV1Error(e))
      return undefined
    } finally {
      setBusy(false)
    }
  }, [])
  return { busy, error, setError, run }
}
