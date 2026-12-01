import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'

const EXT = path.resolve(__dirname, '../../../src/byoai/browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')

describe('receipts export', () => {
  it('Settings has the Download button and wires it', () => {
    expect(read('options.html')).toContain('id="export-receipts"')
    expect(read('options.js')).toContain("el('export-receipts').addEventListener('click', exportReceipts)")
  })
  it('only the extension pages may ask the worker for the receipts', () => {
    const bg = read('background.js')
    const i = bg.indexOf("msg?.type === 'agent.exportReceipts'")
    expect(i).toBeGreaterThan(0)
    expect(bg.slice(i, i + 300)).toContain('if (!isExtensionPage(sender))')
  })
  it('the file is the shape coriqo-verify receipts reads', () => {
    const bg = read('background.js')
    expect(bg).toContain("kind: 'byoai.extension_receipts.v1'")
    expect(bg).toContain('receipts: await globalThis.ShieldReceipts.list()')
    expect(bg).toContain('file.rekor_anchors = anchors')
  })
  it('Settings never tells people to verify with the key inside the file', () => {
    expect(read('options.html')).toContain('never the key written inside the file')
  })
})
