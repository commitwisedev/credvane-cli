// Getting the job's OIDC token from the runner, and describing a token's claims for error messages.
import type { Runner } from './runner.js'

export const NO_TOKEN =
  'this job has no OIDC token: give it `permissions: id-token: write` (Forgejo: `enable-openid-connect: true`). ' +
  'Pull requests from forks never get one'

/** Asks the runner (GitHub, Forgejo, Gitea) for a token with the audience. */
export async function requestToken(runner: Runner, audience: string): Promise<string> {
  const requestUrl = runner.env.ACTIONS_ID_TOKEN_REQUEST_URL
  const runnerToken = runner.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN
  if (!requestUrl || !runnerToken) throw new Error(NO_TOKEN)
  let url: URL
  try {
    url = new URL(requestUrl)
  } catch {
    throw new Error('ACTIONS_ID_TOKEN_REQUEST_URL is not a URL')
  }
  url.searchParams.set('audience', audience)
  let res: Response
  try {
    res = await fetch(url, {
      headers: { Authorization: `bearer ${runnerToken}`, Accept: 'application/json' },
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
    })
  } catch (e) {
    throw new Error(`asking the runner for an OIDC token: ${(e as Error).message}`, { cause: e })
  }
  if (res.status !== 200) throw new Error(`the runner refused an OIDC token (${res.status})`)
  let value: unknown
  try {
    value = ((await res.json()) as { value?: unknown }).value
  } catch {
    value = undefined
  }
  if (typeof value !== 'string' || value.split('.').length !== 3) {
    throw new Error("the runner's OIDC answer had no token")
  }
  return value
}

/**
 * The token's issuer, audience and claims, which are not secret, so a person can compare them with the trust policy.
 * The signature is not checked: this is only for a message.
 */
export function describeClaims(jwt: string): string {
  const payload = jwt.split('.')[1]
  if (!payload) return ''
  let claims: Record<string, unknown>
  try {
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  } catch {
    return ''
  }
  if (!claims || typeof claims !== 'object') return ''
  const skip = new Set(['exp', 'iat', 'nbf', 'jti'])
  const rank = (k: string) => ({ iss: 0, aud: 1, sub: 2 })[k] ?? 3
  return Object.keys(claims)
    .filter((k) => !skip.has(k))
    .sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0))
    .map((k) => `\n  ${k}=${JSON.stringify(claims[k])}`)
    .join('')
}
