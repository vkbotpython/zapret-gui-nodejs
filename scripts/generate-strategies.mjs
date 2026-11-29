/** Generate portable JSON strategies from the bundled release's batch files. */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseBatContent } from '../src/main/strategy-parser.ts'

const bundled = fileURLToPath(new URL('../bundled-assets/', import.meta.url))
const batDir = path.join(bundled, 'bat')
const stratDir = path.join(bundled, 'strategies')
const bats = fs.readdirSync(batDir).filter((name) => /^general.*\.bat$/i.test(name))
if (bats.length === 0) throw new Error('No bundled strategies found')

fs.mkdirSync(stratDir, { recursive: true })
for (const bat of bats) {
  const { strategy, warnings } = parseBatContent(fs.readFileSync(path.join(batDir, bat), 'utf8'), bat)
  if (warnings.length > 0) throw new Error(`${bat}: ${warnings.join('; ')}`)
  fs.writeFileSync(path.join(stratDir, `${strategy.id}.json`), JSON.stringify(strategy, null, 2), 'utf8')
}
console.log(`Generated ${bats.length} strategies into bundled-assets/strategies/.`)
