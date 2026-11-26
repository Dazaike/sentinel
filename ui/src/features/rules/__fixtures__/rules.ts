// SYNTHETIC TEST FIXTURES — real rules response shapes captured from AppEnv(DEFAULT_PACKAGES)
// (see ../../__fixtures__/captured/contract.ts). Expiry times are moved far into the future (or past) so tests do
// not depend on the capture date. Used only by tests and the opt-in dev fixture mode.
import { contract } from "@/features/__fixtures__/captured/contract"
import * as T from "@/lib/v1/types"
import { parse } from "@/lib/v1/validate"

const body = (k: string) => contract[k].body
const FUTURE = "2099-01-01T00:00:00.000Z"

export const fxProposal: T.ProposalRecord = { ...parse(T.proposalRecord, body("rules_proposal_create")), expires_at: FUTURE }
export const fxExpiredProposal: T.ProposalRecord = { ...fxProposal, id: "rprop_expired_fixture", expires_at: "2020-01-01T00:00:00.000Z" }
export const fxUnsupportedProposal = parse(T.proposalRecord, body("rules_proposal_unsupported"))
export const fxPreview: T.RulePreview = { ...parse(T.previewEnvelope, body("rules_preview")).preview, expires_at: FUTURE }
export const fxAcceptResult = parse(T.acceptResult, body("rules_accept"))
export const fxRollbackResult = parse(T.rollbackResult, body("rules_rollback"))
export const fxExceptions = parse(T.paged(T.ruleException), body("rules_exceptions")).items
