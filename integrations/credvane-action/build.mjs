// Bundle src/ into dist/index.js, the file action.yml runs. dist/ is committed: a runner runs the action straight from
// its repository, with no install step. CI rebuilds it and fails if the committed copy differs.
import { readFileSync } from 'node:fs'
import { build } from 'esbuild'

const { version } = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'))

await build({
  entryPoints: ['src/index.ts'],
  outfile: 'dist/index.js',
  bundle: true,
  platform: 'node',
  target: 'node24',
  format: 'esm',
  legalComments: 'none',
  define: { __ACTION_VERSION__: JSON.stringify(version) },
  banner: { js: '// Built from src/ by build.mjs; do not edit.' },
})
