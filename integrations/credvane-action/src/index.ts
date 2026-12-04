import { run } from './action.js'
import { error, processRunner } from './runner.js'

run(processRunner).catch((e: unknown) => {
  error(processRunner, e instanceof Error ? e.message : String(e))
  process.exitCode = 1
})
