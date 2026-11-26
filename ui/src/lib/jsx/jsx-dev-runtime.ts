/** Development counterpart of ./jsx-runtime.ts (same mapping; see there). */
import { Fragment, jsxDEV as reactJsxDEV } from "react/jsx-dev-runtime"
import { displayProps } from "./display"

export { Fragment }
export type { JSX } from "react/jsx-dev-runtime"

export const jsxDEV: typeof reactJsxDEV = (type, props, key, isStatic, source, self) =>
  reactJsxDEV(type, displayProps(type, props), key, isStatic, source, self)
