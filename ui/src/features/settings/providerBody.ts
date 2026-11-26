import type { ProviderInput } from "@/lib/v1/api"
import type { AiProvider } from "@/lib/v1/types"

const num = (s: string): number | null => (s.trim() === "" || !Number.isFinite(Number(s)) ? null : Number(s))

export interface ProviderForm {
  name: string
  endpoint: string
  model: string
  inPrice: string
  outPrice: string
  timeout: string
  maxOut: string
  enabled: boolean
  jsonMode: boolean
  apiKey: string
  clearKey: boolean
}

/**
 * `POST /providers` body (schema `sentinel.ai.schemas.PROVIDER`: additionalProperties false, no `kind`/`locality`,
 * top-level `timeout_s`/`max_output_tokens`). Returns an error string for input the server would reject.
 */
export function providerBody(initial: Pick<AiProvider, "id"> | null, f: ProviderForm): ProviderInput | string {
  if (!initial && !f.endpoint.trim()) return "An endpoint URL is required."
  if (!f.name.trim()) return "A name is required."
  const model = f.model.trim()
  if (model && !/^[A-Za-z0-9._:/@+-]{1,200}$/.test(model)) return "The model id may only contain letters, digits and . _ : / @ + -"
  const timeout = num(f.timeout)
  if (f.timeout.trim() && (timeout === null || timeout < 1 || timeout > 600)) return "Timeout must be 1 to 600 seconds."
  const maxOut = num(f.maxOut)
  if (f.maxOut.trim() && (maxOut === null || !Number.isInteger(maxOut) || maxOut < 256 || maxOut > 32768)) return "Max output tokens must be a whole number from 256 to 32768."
  const inP = num(f.inPrice)
  const outP = num(f.outPrice)
  if ((f.inPrice.trim() && (inP === null || inP < 0)) || (f.outPrice.trim() && (outP === null || outP < 0))) return "Prices must be non-negative numbers (blank = unknown)."
  return {
    ...(initial ? { id: initial.id } : {}),
    name: f.name.trim(),
    ...(f.endpoint.trim() ? { endpoint: f.endpoint.trim() } : {}),
    default_model: model || null,
    ...(timeout !== null ? { timeout_s: timeout } : {}),
    ...(maxOut !== null ? { max_output_tokens: maxOut } : {}),
    pricing: { input_per_mtok: inP, output_per_mtok: outP, currency: "USD" },
    enabled: f.enabled,
    json_mode: f.jsonMode,
    ...(f.apiKey ? { api_key: f.apiKey } : f.clearKey ? { clear_api_key: true } : {}),
  }
}
