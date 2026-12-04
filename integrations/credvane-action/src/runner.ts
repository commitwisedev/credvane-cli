// The runner side: inputs, workflow commands and the files the runner reads after the step. GitHub, Forgejo and Gitea
// runners share these, so the action needs no toolkit library (@actions/core) and has no runtime dependencies.
import { appendFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'

export type Env = Record<string, string | undefined>

/** Where the action talks to the runner. Tests pass their own. */
export interface Runner {
  env: Env
  /** One line of the step's log; workflow commands (::add-mask::) are read from it. */
  log(line: string): void
}

export const processRunner: Runner = {
  env: process.env,
  log: (line) => process.stdout.write(line + '\n'),
}

/** An input as the runner passes it: INPUT_<NAME>, upper case, spaces as underscores, trimmed. */
export function input(runner: Runner, name: string): string {
  return (runner.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] ?? '').trim()
}

// Workflow command data is percent-escaped, like @actions/core does.
function escapeData(s: string): string {
  return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')
}

/**
 * Registers a value with the log masking: the whole value and, for a multi-line value such as a private key, each
 * line on its own, because the runner masks output line by line.
 */
export function mask(runner: Runner, value: string): void {
  const parts = new Set<string>()
  for (const line of value.replace(/\r\n/g, '\n').split('\n')) {
    const t = line.trim()
    if (t) parts.add(t)
  }
  if (value.trim()) parts.add(value)
  for (const p of parts) runner.log(`::add-mask::${escapeData(p)}`)
}

export function error(runner: Runner, message: string): void {
  runner.log(`::error::${escapeData(message)}`)
}

/** A heredoc delimiter the value cannot end early. */
function delimiter(values: string[]): string {
  for (;;) {
    const d = `CREDVANE_${randomBytes(12).toString('hex')}`
    if (!values.some((v) => v.includes(d))) return d
  }
}

/**
 * Appends NAME=value pairs to the runner's file ($GITHUB_ENV or $GITHUB_OUTPUT) with the multi-line syntax, in one
 * write, so the step sets all of them or none.
 */
export function appendToFile(runner: Runner, variable: 'GITHUB_ENV' | 'GITHUB_OUTPUT', pairs: [string, string][]) {
  const path = runner.env[variable]
  if (!path) throw new Error(`$${variable} is not set; is this running in an Actions job?`)
  let text = ''
  for (const [name, value] of pairs) {
    const d = delimiter([value])
    text += `${name}<<${d}\n${value}\n${d}\n`
  }
  appendFileSync(path, text, { encoding: 'utf8', mode: 0o600 })
}
