// Credvane's machine API, version 1: GET /api/v1/credentials/{spec-key} with the workload's OIDC token.
//
// This file is the action's whole contract with the server. A major version of the action speaks one version of the
// API; when Credvane adds /api/v2, a new major version of the action moves to it, and pipelines pinned to @v1 keep
// working against servers that still serve v1.
import { describeClaims } from './oidc.js'

export const API_PATH = '/api/v1/credentials/'

declare const __ACTION_VERSION__: string
export const ACTION_VERSION = typeof __ACTION_VERSION__ === 'string' ? __ACTION_VERSION__ : 'dev'

/** Credvane's address, checked (HTTPS, or plain HTTP only to this machine), without a trailing slash. */
export function credvaneUrl(raw: string): string {
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    throw new Error(`"${raw}" is not a Credvane address; use https://credvane.example.com`)
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error(`"${raw}" is not a Credvane address; use https://credvane.example.com`)
  }
  if (u.protocol === 'http:' && !isLoopback(u.hostname)) {
    throw new Error(`refusing to send a token over plain HTTP to ${u.host}; use https://`)
  }
  if (u.search || u.hash || u.username || u.password) {
    throw new Error(`"${raw}" is not a Credvane address; give the address only, like https://credvane.example.com`)
  }
  return u.href.replace(/\/+$/, '')
}

function isLoopback(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '')
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\./.test(h)
}

/** The default audience: <url>/w/<identity>. */
export function audienceFor(base: string, identity: string): string {
  return `${base}/w/${identity}`
}

export class CredvaneError extends Error {}

/** A message a person can act on. It names the spec and the token's claims, never a value or the token itself. */
export function describeStatus(status: number, spec: string, serverMessage: string, token: string): string {
  const server = serverMessage ? ` (Credvane said: ${serverMessage})` : ''
  switch (status) {
    case 401:
      return (
        'Credvane did not trust the OIDC token: no enabled trust policy names its issuer (the issuer is not ' +
        'configured, or its policies are switched off), the token is expired or not yet valid, or its signature ' +
        `does not check${server}.${describeClaims(token)}`
      )
    case 403:
      return (
        `no trust policy lets this token read "${spec}"${server}. Compare the policy's issuer, audience and claims ` +
        `with the token's:${describeClaims(token)}`
      )
    case 404:
      return `the identity holds no active credential for "${spec}"${server}`
    case 409:
      return `several trust policies match this token; name one with the policy input${server}`
    case 429:
      return `Credvane is limiting requests; try again shortly${server}`
  }
  return `Credvane answered ${status}${server}`
}

/** Reads one credential's value. */
export async function readCredential(base: string, token: string, spec: string, policy: string): Promise<string> {
  const url = new URL(`${base}${API_PATH}${encodeURIComponent(spec)}`)
  if (policy) url.searchParams.set('policy', policy)
  let res: Response
  try {
    res = await fetch(url, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        'User-Agent': `credvane-action/${ACTION_VERSION}`,
      },
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
    })
  } catch (e) {
    const cause = (e as Error & { cause?: Error }).cause?.message ?? (e as Error).message
    throw new CredvaneError(`could not reach Credvane at ${base}: ${cause}`)
  }
  if (res.status >= 300 && res.status < 400) {
    throw new CredvaneError(
      `Credvane answered with a redirect (${res.status}) to "${res.headers.get('location') ?? ''}"; check the ` +
        'address (it is not followed)',
    )
  }
  // Never echo the body: for a read it holds the value.
  const text = await res.text()
  let body: { value?: unknown; message?: unknown } | undefined
  try {
    body = JSON.parse(text)
  } catch {
    body = undefined
  }
  if (res.status !== 200) {
    const message = typeof body?.message === 'string' ? body.message : ''
    throw new CredvaneError(describeStatus(res.status, spec, message, token))
  }
  if (typeof body?.value !== 'string') {
    throw new CredvaneError(`Credvane's answer was not the expected JSON; is ${base} a Credvane server?`)
  }
  return body.value
}
