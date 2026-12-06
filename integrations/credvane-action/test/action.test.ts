import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { defaultName, parseCredentials, run } from '../src/action.js'
import { credvaneUrl } from '../src/credvane.js'
import type { Runner } from '../src/runner.js'

const VALUES: Record<string, string> = {
  'deploy-key': 's3cret-deploy-value',
  'ssh-key': '-----BEGIN KEY-----\nline-two-s3cret\nline-three-s3cret\n-----END KEY-----',
  percent: '50%-s3cret',
}
const identity = '0f3b6c1e-0000-4000-8000-000000000001'

function jwt(claims: object): string {
  const e = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${e({ alg: 'RS256' })}.${e(claims)}.c2ln`
}

// A fake runner token endpoint and a fake Credvane on one server.
let server: Server
let base: string
let requests: { path: string; headers: IncomingMessage['headers'] }[]
let issued: string[]

beforeAll(async () => {
  server = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://x')
    requests.push({ path: req.url ?? '', headers: req.headers })
    const json = (status: number, body: object) => {
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (u.pathname === '/token') {
      if (req.headers.authorization !== 'bearer runner-token') return json(401, {})
      const t = jwt({ iss: 'https://token.example.com', aud: u.searchParams.get('audience'), sub: 'repo:x', exp: 1 })
      issued.push(t)
      return json(200, { value: t })
    }
    if (u.pathname === '/moved/api/v1/credentials/deploy-key') {
      res.writeHead(302, { Location: 'https://elsewhere.example.com/' })
      return res.end()
    }
    const m = /^\/api\/v1\/credentials\/(.+)$/.exec(u.pathname)
    if (m) {
      const key = decodeURIComponent(m[1]!)
      if (key === 'forbidden') return json(403, { message: 'no policy' })
      if (key === 'conflict') return json(409, {})
      if (key === 'untrusted') return json(401, {})
      const value = VALUES[key]
      if (value === undefined) return json(404, { message: 'no active credential' })
      return json(200, { specKey: key, value })
    }
    json(404, {})
  })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
afterAll(() => new Promise<void>((r) => server.close(() => r())))

let dir: string
let log: string[]
beforeEach(() => {
  requests = []
  issued = []
  log = []
  dir = mkdtempSync(join(tmpdir(), 'credvane-action-'))
  writeFileSync(join(dir, 'env'), '')
  writeFileSync(join(dir, 'output'), '')
})

function runner(inputs: Record<string, string>, env: Record<string, string> = {}): Runner {
  const e: Record<string, string> = {
    GITHUB_ENV: join(dir, 'env'),
    GITHUB_OUTPUT: join(dir, 'output'),
    ACTIONS_ID_TOKEN_REQUEST_URL: `${base}/token?api-version=2.0`,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'runner-token',
    INPUT_URL: base,
    INPUT_IDENTITY: identity,
    INPUT_EXPORT: 'env',
    ...env,
  }
  for (const [k, v] of Object.entries(inputs)) e[`INPUT_${k.toUpperCase()}`] = v
  return { env: e, log: (line) => log.push(line) }
}

/** The pairs written with the NAME<<DELIM syntax. */
function parsePairs(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  const re = /^(\w+)<<(\S+)\n([\s\S]*?)\n\2$/gm
  for (const m of text.matchAll(re)) out[m[1]!] = m[3]!
  return out
}

/** No log line shows a value except the mask commands. */
function expectNoLeak() {
  for (const line of log) {
    if (line.startsWith('::add-mask::')) continue
    expect(line).not.toMatch(/s3cret/)
  }
}

describe('run', () => {
  it('reads, masks and exports to GITHUB_ENV', async () => {
    await run(runner({ credentials: 'deploy-key\n  ssh-key=SSH_KEY  # the key\npercent=P', policy: 'ci' }))
    expect(parsePairs(readFileSync(join(dir, 'env'), 'utf8'))).toEqual({
      DEPLOY_KEY: VALUES['deploy-key'],
      SSH_KEY: VALUES['ssh-key'],
      P: VALUES.percent,
    })
    expect(log).toContain('::add-mask::s3cret-deploy-value')
    expect(log).toContain('::add-mask::line-two-s3cret')
    expect(log).toContain('::add-mask::line-three-s3cret')
    expect(log).toContain('::add-mask::50%25-s3cret')
    expect(log).toContain(`::add-mask::${issued[0]}`)
    // Every value is masked before anything is written.
    expect(log.at(-1)).toBe('Read 3 credentials from Credvane into the environment: DEPLOY_KEY, SSH_KEY, P')
    expectNoLeak()
  })

  it('asks for the audience <url>/w/<identity> and sends the policy and a user agent', async () => {
    await run(runner({ credentials: 'deploy-key', policy: 'ci' }))
    const token = requests.find((r) => r.path.startsWith('/token'))!
    expect(new URL(token.path, base).searchParams.get('audience')).toBe(`${base}/w/${identity}`)
    expect(new URL(token.path, base).searchParams.get('api-version')).toBe('2.0')
    const read = requests.find((r) => r.path.startsWith('/api/'))!
    expect(read.path).toBe('/api/v1/credentials/deploy-key?policy=ci')
    expect(read.headers.authorization).toBe(`Bearer ${issued[0]}`)
    expect(read.headers['user-agent']).toMatch(/^credvane-action\//)
  })

  it('uses the audience input instead of the identity', async () => {
    await run(runner({ credentials: 'deploy-key', identity: '', audience: 'https://custom.example.com' }))
    const token = requests.find((r) => r.path.startsWith('/token'))!
    expect(new URL(token.path, base).searchParams.get('audience')).toBe('https://custom.example.com')
  })

  it('sets a JSON output with export: output, and leaves GITHUB_ENV alone', async () => {
    await run(runner({ credentials: 'deploy-key ssh-key', export: 'output' }))
    const out = parsePairs(readFileSync(join(dir, 'output'), 'utf8'))
    expect(JSON.parse(out.credentials!)).toEqual({ DEPLOY_KEY: VALUES['deploy-key'], SSH_KEY: VALUES['ssh-key'] })
    expect(readFileSync(join(dir, 'env'), 'utf8')).toBe('')
    expectNoLeak()
  })

  it('sets nothing when one read fails', async () => {
    await expect(run(runner({ credentials: 'deploy-key missing-key' }))).rejects.toThrow(
      'the identity holds no active credential for "missing-key" (Credvane said: no active credential)',
    )
    expect(readFileSync(join(dir, 'env'), 'utf8')).toBe('')
    expectNoLeak()
  })

  it('lists the claims on 403, never the token', async () => {
    const err = await run(runner({ credentials: 'forbidden' })).catch((e: Error) => e)
    expect(err).toBeInstanceOf(Error)
    const message = (err as Error).message
    expect(message).toContain('no trust policy lets this token read "forbidden"')
    expect(message).toContain('iss="https://token.example.com"')
    expect(message).toContain(`aud="${base}/w/${identity}"`)
    expect(message).not.toContain('exp=')
    expect(message).not.toContain(issued[0])
  })

  it('names a switched-off policy among the causes of a 401', async () => {
    const err = await run(runner({ credentials: 'untrusted' })).catch((e: Error) => e)
    const message = (err as Error).message
    expect(message).toContain('did not trust the OIDC token')
    expect(message).toContain('its policies are switched off')
    expect(message).toContain('iss="https://token.example.com"')
  })

  it('asks for the policy input on 409', async () => {
    await expect(run(runner({ credentials: 'conflict' }))).rejects.toThrow('name one with the policy input')
  })

  it('says how to get a token when the job has none', async () => {
    await expect(run(runner({ credentials: 'deploy-key' }, { ACTIONS_ID_TOKEN_REQUEST_URL: '' }))).rejects.toThrow(
      'permissions: id-token: write',
    )
  })

  it('does not follow redirects', async () => {
    await expect(run(runner({ credentials: 'deploy-key', url: `${base}/moved` }))).rejects.toThrow(
      'Credvane answered with a redirect (302)',
    )
  })

  it('needs the identity or the audience', async () => {
    await expect(run(runner({ credentials: 'deploy-key', identity: '' }))).rejects.toThrow('set the identity input')
    await expect(run(runner({ credentials: 'deploy-key', identity: '../x' }))).rejects.toThrow('not an identity id')
    expect(requests).toEqual([])
  })

  it('refuses a bad export', async () => {
    await expect(run(runner({ credentials: 'deploy-key', export: 'file' }))).rejects.toThrow('export is env or output')
  })
})

describe('credvaneUrl', () => {
  it('allows HTTPS, and plain HTTP only to this machine', () => {
    expect(credvaneUrl('https://credvane.example.com/')).toBe('https://credvane.example.com')
    expect(credvaneUrl('https://example.com/credvane/')).toBe('https://example.com/credvane')
    expect(credvaneUrl('http://localhost:9091')).toBe('http://localhost:9091')
    expect(() => credvaneUrl('http://credvane.example.com')).toThrow('plain HTTP')
    expect(() => credvaneUrl('ftp://credvane.example.com')).toThrow('not a Credvane address')
    expect(() => credvaneUrl('https://credvane.example.com/?x=1')).toThrow('address only')
  })
})

describe('parseCredentials', () => {
  it('reads lines, spaces, commas, comments and names', () => {
    expect(parseCredentials('deploy-key, npm.token\n# comment\napi-key=API  ')).toEqual([
      { spec: 'deploy-key', name: 'DEPLOY_KEY' },
      { spec: 'npm.token', name: 'NPM_TOKEN' },
      { spec: 'api-key', name: 'API' },
    ])
  })

  it('refuses bad names, duplicates and nothing', () => {
    expect(() => parseCredentials('x=1BAD')).toThrow('not a valid environment variable name')
    expect(() => parseCredentials('=NAME')).toThrow('expected spec-key')
    expect(() => parseCredentials('a-b a_b')).toThrow('A_B is set twice')
    expect(() => parseCredentials(' # nothing')).toThrow('names no spec keys')
    expect(() => defaultName('9lives')).toThrow('map it explicitly')
  })
})
