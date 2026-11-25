// server.py replaces the __TOKEN__ placeholder in the served index.html.
const TOKEN = document.querySelector<HTMLMetaElement>('meta[name="sentinel-token"]')?.content ?? ""

export async function api<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "X-Token": TOKEN, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return r.json() as Promise<T>
}
