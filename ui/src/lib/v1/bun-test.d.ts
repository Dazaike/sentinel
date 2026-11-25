// Minimal typings for Bun's built-in test runner so `tsc -b` can type-check `*.test.ts(x)` without adding
// `bun-types` to package.json. Only the matchers these tests use are declared. If the lead adds `bun-types`,
// delete this file.
declare const Bun: {
  CryptoHasher: new (algorithm: "sha256") => { update(data: string): { digest(encoding: "hex"): string } }
}

declare module "bun:test" {
  type TestFn = () => void | Promise<unknown>
  interface AsyncMatchers {
    toThrow(expected?: unknown): Promise<void>
    toBeInstanceOf(cls: unknown): Promise<void>
    toMatchObject(expected: unknown): Promise<void>
    toEqual(expected: unknown): Promise<void>
  }
  interface Matchers {
    toBe(expected: unknown): void
    toEqual(expected: unknown): void
    toMatchObject(expected: unknown): void
    toBeNull(): void
    toBeUndefined(): void
    toBeDefined(): void
    toBeTruthy(): void
    toBeFalsy(): void
    toContain(expected: unknown): void
    toMatch(expected: RegExp | string): void
    toHaveLength(n: number): void
    toThrow(expected?: unknown): void
    toBeInstanceOf(cls: unknown): void
    toBeGreaterThan(n: number): void
    not: Matchers
    rejects: AsyncMatchers
    resolves: AsyncMatchers
  }
  export function test(name: string, fn: TestFn): void
  export function describe(name: string, fn: () => void): void
  export function beforeEach(fn: TestFn): void
  export function afterEach(fn: TestFn): void
  export function expect(value: unknown): Matchers
}
