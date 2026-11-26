/**
 * The UI's JSX runtime (`jsxImportSource: "@/lib/jsx"` in vite.config.ts and tsconfig): React's runtime, with the
 * displayed text of DOM elements passed through `displayProps` so bidi controls are visible (QA-37).
 */
import { Fragment, jsx as reactJsx, jsxs as reactJsxs } from "react/jsx-runtime"
import { displayProps } from "./display"

export { Fragment }
export type { JSX } from "react/jsx-runtime"

export const jsx: typeof reactJsx = (type, props, key) => reactJsx(type, displayProps(type, props), key)
export const jsxs: typeof reactJsxs = (type, props, key) => reactJsxs(type, displayProps(type, props), key)
