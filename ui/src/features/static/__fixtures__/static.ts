// SYNTHETIC TEST FIXTURES — real static-analysis response shapes captured from AppEnv(DEFAULT_PACKAGES) analysing
// the harmless synthetic PE from tests/staticanalysis/pegen.py (see ../../__fixtures__/captured/contract.ts).
// The PE carries hostile-looking strings on purpose. Used only by tests and the opt-in dev fixture mode.
import { contract } from "@/features/__fixtures__/captured/contract"
import * as T from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"

const body = (k: string) => contract[k].body

export const fxArtifact = parse(T.artifact, body("static_artifact_register"))
export const fxStatic = parse(T.staticResult, body("static_result"))
export const fxStaticUnsupported = parse(T.staticResult, body("static_unsupported_result"))
export const fxStrings = parse(T.paged(T.staticString), body("static_strings")).items
export const fxImports = parse(T.paged(T.staticImport), body("static_imports")).items
export const fxCapabilities = parse(T.paged(T.capability), body("static_capabilities")).items
export const fxTools = parse(T.paged(T.tool), body("static_tools")).items
