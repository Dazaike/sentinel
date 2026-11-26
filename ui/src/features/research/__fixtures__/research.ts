// SYNTHETIC TEST FIXTURES — real intel response shapes captured from AppEnv(DEFAULT_PACKAGES) with a fake
// transport (see ../../__fixtures__/captured/contract.ts). Used only by tests and the opt-in dev fixture mode.
import { contract } from "@/features/__fixtures__/captured/contract"
import * as T from "@/lib/v1/types"
import { obj, parse, unknownValue } from "@/lib/v1/validate"

const body = (k: string) => contract[k].body

export const fxIntelProviders = parse(T.items(T.intelProvider), body("intel_providers")).items
export const fxResearch = parse(T.research, body("intel_research"))
export const fxResearchAccepted = parse(T.researchAccepted, body("intel_research_accepted"))
export const fxSources = [parse(T.intelSource, body("intel_source"))]
/** `details` of the 403 approval_required answer: the server's exact plan. */
export const fxIntelApprovalNeeded = parse(T.intelApprovalNeeded, parse(obj({ error: obj({ details: unknownValue }) }), body("intel_research_approval_required")).error.details)
