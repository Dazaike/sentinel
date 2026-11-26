/** Limits of `POST /deep/functions/share` (docs/api/deep.md §1, §1.4). */
export const SHARE_MAX_FUNCTIONS = 50
export const SHARE_MAX_PSEUDOCODE = 10
export const SHARE_PSEUDOCODE_CAP = 16_000

export interface ShareRequest {
  investigation_id: string
  artifact_id: string
  function_ids: string[]
  include_pseudocode?: string[]
}

/**
 * The exact share body: metadata for every selected function; pseudocode only for functions explicitly ticked
 * (and still selected). Never carries `approval_id`: shared code stays local evidence. Returns a reason string when
 * the selection cannot be shared.
 */
export function shareRequest(investigationId: string, artifactId: string, selected: readonly string[], ticked: ReadonlySet<string>): ShareRequest | string {
  const ids = [...new Set(selected)]
  if (!ids.length) return "Select at least one function."
  if (ids.length > SHARE_MAX_FUNCTIONS) return `At most ${SHARE_MAX_FUNCTIONS} functions can be shared at once.`
  const pseudo = ids.filter((id) => ticked.has(id))
  if (pseudo.length > SHARE_MAX_PSEUDOCODE) return `Pseudocode can be included for at most ${SHARE_MAX_PSEUDOCODE} functions.`
  const body: ShareRequest = { investigation_id: investigationId, artifact_id: artifactId, function_ids: ids }
  if (pseudo.length) body.include_pseudocode = pseudo
  return body
}

/** What the server stores for one function's pseudocode (cut at 16,000 characters). */
export const sharedPseudocode = (text: string) => (text.length > SHARE_PSEUDOCODE_CAP ? { text: text.slice(0, SHARE_PSEUDOCODE_CAP), truncated: true } : { text, truncated: false })
