/**
 * Minimal defensive response validation (no dependencies).
 *
 * Every v1 response passes through a `Check` before the UI sees it. A response that does not match the
 * frozen contract becomes an `InvalidResponseError` carrying the JSON path, which the client turns into a
 * visible typed error instead of a render crash. Objects keep only declared keys, so extra fields added by
 * backend owners are tolerated and ignored.
 */

export class InvalidResponseError extends Error {
  readonly path: string
  constructor(path: string, message: string) {
    super(`${path}: ${message}`)
    this.name = "InvalidResponseError"
    this.path = path
  }
}

export type Check<T> = (v: unknown, path: string) => T
export type Infer<C> = C extends Check<infer T> ? T : never

const fail = (path: string, msg: string): never => {
  throw new InvalidResponseError(path, msg)
}

const kindOf = (v: unknown) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v)

export const str: Check<string> = (v, p) => (typeof v === "string" ? v : fail(p, `expected string, got ${kindOf(v)}`))

export const num: Check<number> = (v, p) => (typeof v === "number" && Number.isFinite(v) ? v : fail(p, `expected number, got ${kindOf(v)}`))

export const int: Check<number> = (v, p) => (Number.isInteger(v) ? (v as number) : fail(p, `expected integer, got ${kindOf(v)}`))

export const bool: Check<boolean> = (v, p) => (typeof v === "boolean" ? v : fail(p, `expected boolean, got ${kindOf(v)}`))

/** Anything JSON; used for opaque, untrusted payloads that are only ever rendered as text. */
export const unknownValue: Check<unknown> = (v) => v

/** A fraction in [0, 1]; progress is only ever a measured fraction. */
export const fraction: Check<number> = (v, p) => {
  const n = num(v, p)
  return n >= 0 && n <= 1 ? n : fail(p, "expected a fraction between 0 and 1")
}

export const nullable =
  <T>(c: Check<T>): Check<T | null> =>
  (v, p) =>
    v === null ? null : c(v, p)

/** Missing or `undefined` key. `null` is not accepted unless wrapped in `nullable`. */
export const optional =
  <T>(c: Check<T>): Check<T | undefined> =>
  (v, p) =>
    v === undefined ? undefined : c(v, p)

/** Missing key falls back to `d` (for fields the contract marks optional but the UI always needs). */
export const withDefault =
  <T>(c: Check<T>, d: T): Check<T> =>
  (v, p) =>
    v === undefined || v === null ? d : c(v, p)

export const oneOf =
  <const T extends readonly string[]>(values: T): Check<T[number]> =>
  (v, p) =>
    typeof v === "string" && (values as readonly string[]).includes(v) ? (v as T[number]) : fail(p, `expected one of ${values.join("|")}, got ${JSON.stringify(v)?.slice(0, 40)}`)

export const literal =
  <const T extends string | number | boolean>(value: T): Check<T> =>
  (v, p) =>
    v === value ? value : fail(p, `expected ${JSON.stringify(value)}`)

export const arr =
  <T>(c: Check<T>, max = 100_000): Check<T[]> =>
  (v, p) => {
    if (!Array.isArray(v)) return fail(p, `expected array, got ${kindOf(v)}`)
    if (v.length > max) return fail(p, `array longer than ${max}`)
    return v.map((x, i) => c(x, `${p}[${i}]`))
  }

export const tuple2 =
  <A, B>(a: Check<A>, b: Check<B>): Check<[A, B]> =>
  (v, p) => {
    if (!Array.isArray(v) || v.length < 2) return fail(p, "expected a pair")
    return [a(v[0], `${p}[0]`), b(v[1], `${p}[1]`)]
  }

export const record =
  <T>(c: Check<T>): Check<Record<string, T>> =>
  (v, p) => {
    if (typeof v !== "object" || v === null || Array.isArray(v)) return fail(p, `expected object, got ${kindOf(v)}`)
    const out: Record<string, T> = {}
    for (const [k, x] of Object.entries(v)) out[k] = c(x, `${p}.${k}`)
    return out
  }

type Shape = Record<string, Check<unknown>>
type OptionalKeys<S extends Shape> = { [K in keyof S]: undefined extends Infer<S[K]> ? K : never }[keyof S]
type Flat<T> = { [K in keyof T]: T[K] }
/** Keys whose check may yield `undefined` (from `optional`) become optional properties. */
type ObjOf<S extends Shape> = Flat<{ [K in Exclude<keyof S, OptionalKeys<S>>]: Infer<S[K]> } & { [K in OptionalKeys<S>]?: Infer<S[K]> }>

export const obj =
  <S extends Shape>(shape: S): Check<ObjOf<S>> =>
  (v, p) => {
    if (typeof v !== "object" || v === null || Array.isArray(v)) return fail(p, `expected object, got ${kindOf(v)}`)
    const src = v as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const k of Object.keys(shape)) {
      const r = shape[k](src[k], `${p}.${k}`)
      if (r !== undefined) out[k] = r
    }
    return out as ObjOf<S>
  }

export const anyOf =
  <A, B>(a: Check<A>, b: Check<B>): Check<A | B> =>
  (v, p) => {
    try {
      return a(v, p)
    } catch (e) {
      if (!(e instanceof InvalidResponseError)) throw e
      return b(v, p)
    }
  }

export function parse<T>(c: Check<T>, v: unknown, path = "$"): T {
  return c(v, path)
}
