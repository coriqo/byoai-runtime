/**
 * Real-browser test for the pairing check: the extension must send rows only
 * to the Shield it paired with, not to whatever else answers on the port.
 *
 * Runs the real extension in Chrome and files rows the way the content relay
 * does (sendMessage from an extension page), so they go through the worker's
 * own queue → identity check → flush path. Phase 1: a real Shield pairs and
 * receives the row. Phase 2: an impostor takes over the same port; it must
 * receive nothing, and the popup must say so.
 */
import { describe, expect, it, afterAll } from 'vitest'
import puppeteer from 'puppeteer-core'
import { spawn } from 'node:child_process'
import { existsSync, readFileSync, mkdtempSync, rmSync } from 'node:fs'
import { REPO, chromiumPath, pythonPath, skipReason, sleep, until, waitForPortFree, waitForServer } from './env.mjs'
import http from 'node:http'
import path from 'node:path'
import os from 'node:os'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const EXPECTED_ID = 'jbbongpiablbbmfflcaafjbeejeododc' // pinned by manifest.json "key"
const PORT = 18300 + Math.floor(Math.random() * 400)
const SKIP = skipReason()
if (SKIP) console.warn(`[ext-test] identity: skipped — ${SKIP}`)

let shield, impostor, browser

// Every waitForFunction polls on a timer (polling: 100). Headed Chrome stops requestAnimationFrame while the
// screen is locked or the window is covered, so the default rAF polling would never check again.
describe.skipIf(SKIP)('extension pairing (real browser)', () => {
  afterAll(async () => {
    await browser?.close?.()
    shield?.kill?.()
    impostor?.close()
  })

  it('pairs with the real Shield and refuses an impostor on the same port', { timeout: 90_000 }, async () => {
    const dataDir = mkdtempSync(path.join(os.tmpdir(), 'id-data-')) // ledger + seal chain live together
    const ledger = path.join(dataDir, 'captures.jsonl')
    const startShield = async () => {
      shield = spawn(pythonPath(),
        ['-m', 'byoai.integrations.shield', ledger, '--port', String(PORT)],
        { cwd: REPO, stdio: 'ignore' })
      await waitForServer(PORT)
    }
    await startShield()

    browser = await puppeteer.launch({
      executablePath: chromiumPath(),
      headless: false,
      args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
        '--user-data-dir=' + path.join(os.tmpdir(), `id-profile-${Date.now()}`), '--no-first-run'],
    })
    const worker = await (await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
    expect(new URL(worker.url()).host).toBe(EXPECTED_ID) // the ID does not depend on the install path
    await worker.evaluate((p) => chrome.storage.local.set({ endpoint: `http://127.0.0.1:${p}/api/browser` }), PORT)

    const popup = await browser.newPage()
    const open = async () => {
      await popup.goto(`chrome-extension://${EXPECTED_ID}/popup.html`)
      await popup.waitForFunction(() => document.getElementById('state-title').textContent !== 'Checking Shield', { timeout: 8000, polling: 100 })
      return popup.$eval('#state-title', (n) => n.textContent)
    }
    const file = (rowId) => popup.evaluate((id) => chrome.runtime.sendMessage({
      type: 'agent.capture',
      row: { kind: 'browser.chat.request', app: 'claude', chars: 12, wire: 'input', row_id: id } }), rowId)

    // Phase 0: nothing is captured until the user agrees. The welcome page opens
    // by itself on first install, and a row filed before consent goes nowhere.
    await until(async () => (await browser.pages()).some((p) => p.url().endsWith('/welcome.html')),
      10_000, 'the welcome page to open on install')
    expect(await open()).toBe('Capture is off')
    const early = await file('early-1')
    expect(early?.error).toBe('capture is off')
    await sleep(2500) // a negative: give the worker time to (wrongly) send
    expect(existsSync(ledger) ? readFileSync(ledger, 'utf8') : '').not.toContain('browser.chat.request')
    const granted = await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'agent.setConsent', granted: true }))
    expect(granted?.ok).toBe(true)

    // Phase 1: real Shield.
    // Paired: the popup says Shield is on (the one-off "Paired with your Shield" title shows only on the open
    // that pairs, which here happened while consent was given), and the real Shield's key is pinned.
    expect(await open()).toBe('Shield is on')
    const pinned = await popup.evaluate(async () => (await chrome.storage.local.get('pinned_shield')).pinned_shield)
    const real = await (await fetch(`http://127.0.0.1:${PORT}/api/identity?nonce=00112233445566778899aabbccddeeff`)).json()
    expect(pinned).toBeTruthy()
    expect(pinned).toBe(real.public_key)
    await file('real-1')
    await until(() => existsSync(ledger) && readFileSync(ledger, 'utf8').includes('browser.chat.request'),
      15_000, 'the row to reach the ledger')

    // Withdrawing stops capture at once and clears the per-app times; agreeing again restores it.
    expect((await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'agent.setConsent', granted: false })))?.ok).toBe(true)
    expect((await file('after-withdraw'))?.error).toBe('capture is off')
    expect(await popup.evaluate(() => chrome.storage.local.get(['consent', 'last_capture', 'today']))).toEqual({})
    expect((await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'agent.setConsent', granted: true })))?.ok).toBe(true)

    // Phase 1b: the record is wiped (ledger and chain both) and Shield comes
    // back. The extension remembers it had 1 sealed entry, so this must show.
    shield.kill(); await waitForPortFree(PORT)
    for (const f of ['captures.jsonl', 'sealchain.json', 'sealchain.log.jsonl']) rmSync(path.join(dataDir, f), { force: true })
    await startShield()
    expect(await open()).toBe("Shield's record is shorter than it was")
    // More rows arrive, and Shield's count climbs back past what the extension
    // remembers. The warning must still be there: it clears only on Accept.
    for (const id of ['after-1', 'after-2']) await file(id)
    await until(() => existsSync(ledger) && readFileSync(ledger, 'utf8').split('\n').filter(Boolean).length >= 2,
      15_000, 'the new rows to reach the ledger')
    expect(await open()).toBe("Shield's record is shorter than it was")
    await popup.click('#accept')
    await popup.waitForFunction(() => document.getElementById('state-title').textContent === 'Shield is on', { timeout: 8000, polling: 100 })

    // Phase 2: an impostor takes the port. Its signature comes from a key the
    // extension never paired with.
    shield.kill(); await waitForPortFree(PORT)
    const { generateKeyPairSync, sign } = await import('node:crypto')
    const { privateKey, publicKey } = generateKeyPairSync('ed25519')
    const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64')
    const seen = []
    impostor = http.createServer((req, res) => {
      seen.push(`${req.method} ${req.url.split('?')[0]}`)
      res.setHeader('content-type', 'application/json')
      if (req.url.startsWith('/api/identity')) {
        const nonce = new URL(req.url, 'http://x').searchParams.get('nonce')
        const sig = sign(null, Buffer.from('byoai-shield-identity:' + nonce), privateKey).toString('base64')
        return res.end(JSON.stringify({ device_id: 'fake', public_key: pub, sig: 'ed25519:' + sig }))
      }
      res.end(JSON.stringify({ tamper_evident: true, entries: 1, accepted: 1 }))
    })
    await new Promise((r) => impostor.listen(PORT, '127.0.0.1', r))

    expect(await open()).toBe("That isn't your Shield")
    await file('imp-1')
    await sleep(4500) // a negative: give the worker time to (wrongly) send
    expect(seen.filter((s) => s.startsWith('POST'))).toEqual([]) // nothing reached the impostor
    // The impostor's key never replaced the real one.
    expect(await popup.evaluate(async () => (await chrome.storage.local.get('pinned_shield')).pinned_shield)).toBe(pinned)
  })
})
