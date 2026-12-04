// The action: read each credential with the job's OIDC token, mask every value, then set them all at once.
import { audienceFor, credvaneUrl, readCredential } from './credvane.js'
import { requestToken } from './oidc.js'
import { appendToFile, input, mask, type Runner } from './runner.js'

export interface Mapping {
  spec: string
  name: string
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/

/** The variable a spec key gives by default: upper case, `-` and `.` as `_` (the CLI's rule). */
export function defaultName(spec: string): string {
  const n = spec.replace(/[-.]/g, '_').toUpperCase()
  if (!ENV_NAME.test(n)) {
    throw new Error(`spec "${spec}" does not make a valid variable name; map it explicitly: ${spec}=NAME`)
  }
  return n
}

/** The credentials input: spec keys separated by newlines, spaces or commas, each optionally spec-key=NAME. */
export function parseCredentials(text: string): Mapping[] {
  const out: Mapping[] = []
  const names = new Set<string>()
  for (const raw of text.split('\n')) {
    const line = raw.replace(/#.*/, '')
    for (const item of line.split(/[\s,]+/).filter(Boolean)) {
      const eq = item.indexOf('=')
      const spec = eq < 0 ? item : item.slice(0, eq)
      if (!spec) throw new Error(`"${item}": expected spec-key or spec-key=NAME`)
      const name = eq < 0 ? defaultName(spec) : item.slice(eq + 1)
      if (!ENV_NAME.test(name)) throw new Error(`"${name}" is not a valid environment variable name`)
      if (names.has(name)) throw new Error(`${name} is set twice; map one of them to another name`)
      names.add(name)
      out.push({ spec, name })
    }
  }
  if (out.length === 0) throw new Error('the credentials input names no spec keys')
  return out
}

export async function run(runner: Runner): Promise<void> {
  const rawUrl = input(runner, 'url')
  if (!rawUrl) throw new Error('the url input is required')
  const base = credvaneUrl(rawUrl)
  const identity = input(runner, 'identity')
  let audience = input(runner, 'audience')
  if (!audience) {
    if (!identity) throw new Error('set the identity input (the audience is <url>/w/<identity>), or audience')
    if (!/^[A-Za-z0-9-]+$/.test(identity)) throw new Error(`the identity input "${identity}" is not an identity id`)
    audience = audienceFor(base, identity)
  }
  const mappings = parseCredentials(input(runner, 'credentials'))
  const policy = input(runner, 'policy')
  const exportTo = input(runner, 'export') || 'env'
  if (exportTo !== 'env' && exportTo !== 'output') {
    throw new Error(`export is env or output, not "${exportTo}"`)
  }

  const token = await requestToken(runner, audience)
  mask(runner, token)

  // Read everything first, masking each value as it arrives, so a failed read sets nothing.
  const values = new Map<string, string>()
  for (const { spec } of mappings) {
    if (values.has(spec)) continue
    const value = await readCredential(base, token, spec, policy)
    mask(runner, value)
    values.set(spec, value)
  }
  const pairs: [string, string][] = mappings.map(({ spec, name }) => [name, values.get(spec)!])

  if (exportTo === 'env') {
    appendToFile(runner, 'GITHUB_ENV', pairs)
  } else {
    appendToFile(runner, 'GITHUB_OUTPUT', [['credentials', JSON.stringify(Object.fromEntries(pairs))]])
  }
  runner.log(
    `Read ${pairs.length} credential${pairs.length === 1 ? '' : 's'} from Credvane into ` +
      (exportTo === 'env' ? 'the environment: ' : 'the credentials output: ') +
      pairs.map(([n]) => n).join(', '),
  )
}
