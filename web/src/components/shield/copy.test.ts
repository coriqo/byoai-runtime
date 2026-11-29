// @vitest-environment node
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..', '..', '..', '..')
const read = (...p: string[]) => readFileSync(path.join(REPO, ...p), 'utf8')

describe('Shield copy', () => {
  it('describes the in-page prompt as a card, not a bar', () => {
    const settings = read('web', 'src', 'components', 'shield', 'Settings.tsx')
    expect(settings).toContain('shows a card with Send redacted, Send anyway and Cancel')
    expect(settings).not.toMatch(/\ba bar\b|show the bar/)
    for (const doc of ['README.md', 'CONFIGURATION.md'])
      expect(read(doc)).not.toMatch(/shows a bar|with the bar|warn bar/)
  })
  it('names every app the server knows, so no list shows a raw code', () => {
    const py = read('src', 'byoai', 'integrations', 'shield.py')
    const block = /APP_LABEL = \{([\s\S]*?)\}/.exec(py)![1]!
    const codes = [...block.matchAll(/"([a-z_]+)":/g)].map(m => m[1]!)
    const names = read('web', 'src', 'components', 'shield', 'shared.tsx')
    for (const code of codes) expect(names, code).toMatch(new RegExp(`\\b${code}: '`))
  })
})
