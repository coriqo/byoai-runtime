/**
 * Real-browser test for sign-in and linking: the extension signs in with OAuth
 * (PKCE) against a stub of Coriqo, asks it for a one-time enrolment token for
 * this device, and hands that to a real Shield, which enrols on /v1/enroll.
 * Coriqo's side is a stub here; the real one is private.
 */
import { describe, expect, it, afterAll } from 'vitest'
import puppeteer from 'puppeteer-core'
import { spawn } from 'node:child_process'
import { existsSync, readFileSync, mkdtempSync } from 'node:fs'
import { nativeHostProfile, stubCoriqo } from './coriqo-stub.mjs'
import { REPO, chromiumPath, pythonPath, skipReason, until, waitForServer } from './env.mjs'
import path from 'node:path'
import os from 'node:os'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const EXT_ID = 'jbbongpiablbbmfflcaafjbeejeododc'
const PORT = 18800 + Math.floor(Math.random() * 300)
const SKIP = skipReason()
if (SKIP) console.warn(`[ext-test] link: skipped — ${SKIP}`)

let shield, coriqo, browser

// Every waitForFunction polls on a timer (polling: 100). Headed Chrome stops requestAnimationFrame while the
// screen is locked or the window is covered, so the default rAF polling would never check again.
describe.skipIf(SKIP)('extension sign-in and link (real browser)', () => {
  afterAll(async () => {
    await browser?.close?.()
    shield?.kill?.()
    coriqo?.close()
  })

  it('signs in with OAuth and links this computer to a stub Coriqo', { timeout: 120_000 }, async () => {
    const seen = []
    const clients = []
    coriqo = stubCoriqo(seen, clients)
    await new Promise((r) => coriqo.listen(0, '127.0.0.1', r))
    const base = `http://127.0.0.1:${coriqo.address().port}`

    const dataDir = mkdtempSync(path.join(os.tmpdir(), 'link-data-'))
    const ledger = path.join(dataDir, 'captures.jsonl')
    shield = spawn(pythonPath(), ['-m', 'byoai.integrations.shield', ledger, '--port', String(PORT)], {
      cwd: REPO, stdio: 'ignore',
      // HOME is the scratch dir, so the device key and enrolment never touch the real ~/.byoai/shield
      env: { ...process.env, HOME: dataDir, BYOAI_CORIQO_LINK_HOSTS: `127.0.0.1:${coriqo.address().port}` },
    })
    await waitForServer(PORT)

    const profile = nativeHostProfile(dataDir, EXT_ID, 'link-profile')
    browser = await puppeteer.launch({
      executablePath: chromiumPath(), headless: false,
      args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
        '--user-data-dir=' + profile, '--no-first-run'],
    })
    const worker = await (await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
    await worker.evaluate((p, b) => chrome.storage.local.set({
      endpoint: `http://127.0.0.1:${p}/api/browser`, coriqo_api_base: b,
      coriqo_client_id: 'https://coriqo.test/shield-client.json' }), PORT, base)

    // Pair with the Shield first (first contact pins its key), as a user does by opening the popup.
    const popup = await browser.newPage()
    await popup.goto(`chrome-extension://${EXT_ID}/popup.html`)
    await popup.waitForFunction(() => document.getElementById('state-title').textContent !== 'Checking Shield', { timeout: 10_000, polling: 100 })

    // The way in: a fresh install offers sign-in on the welcome page and in the popup, on a click.
    const opensLogin = async (from, selector) => {
      const before = (await browser.pages()).filter((p) => p.url().endsWith('/login.html')).length
      await from.bringToFront() // clicks do not reach a background tab
      from.click(selector).catch(() => {}) // the popup closes itself after opening the page, so the click may never settle
      await until(async () => (await browser.pages()).filter((p) => p.url().endsWith('/login.html')).length > before,
        10_000, 'the sign-in page to open').catch(async (e) => { throw new Error(`${e.message} after clicking ${selector}; pages: ${(await browser.pages()).map((p) => p.url()).join(' | ')}`) })
    }
    const welcome = await browser.newPage()
    await welcome.goto(`chrome-extension://${EXT_ID}/welcome.html`)
    await opensLogin(welcome, '#connect-coriqo')
    await welcome.close()
    await popup.waitForFunction(() => /Link this computer to your team/.test(document.getElementById('coriqo-line').textContent), { timeout: 10_000, polling: 100 }) // a background tab: no rAF
    await opensLogin(popup, '#connect-coriqo')

    // A saved client id that is not valid must say so, not hang the sign-in.
    const bad = await browser.newPage()
    await worker.evaluate(() => chrome.storage.local.set({ coriqo_client_id: 'not valid' }))
    await bad.goto(`chrome-extension://${EXT_ID}/login.html`)
    await bad.click('#oauth-start')
    await bad.waitForFunction(() => /client id is not valid/.test(document.getElementById('request-msg').textContent), { timeout: 10_000, polling: 100 })
    expect(await bad.$eval('#oauth-start', (b) => b.disabled)).toBe(false)
    await bad.close()
    await worker.evaluate(() => chrome.storage.local.set({ coriqo_client_id: 'https://coriqo.test/shield-client.json' }))

    const page = await browser.newPage()
    await page.emulateTimezone('America/New_York') // the region guess reads the time zone; pin it so the test is the same everywhere
    await page.goto(`chrome-extension://${EXT_ID}/login.html`)
    await page.click('#oauth-start')
    await page.waitForFunction(() => document.getElementById('step-done').classList.contains('active'), { timeout: 30_000, polling: 100 })
    // two workspaces: a picker with readable names, the one near the user preselected
    expect(await page.$$eval('#tenants input[name=tenant]', (o) => o.map((x) => x.value))).toEqual(['coriqo_msp_usa', 'coriqo_msp_uk'])
    expect(await page.$$eval('#tenants .name', (o) => o.map((x) => x.textContent))).toEqual(['Coriqo MSP', 'Coriqo MSP'])
    expect(await page.$$eval('#tenants .region', (o) => o.map((x) => x.textContent))).toEqual(['United States', 'United Kingdom'])
    expect(await page.$eval('#tenants input:checked', (n) => n.value)).toBe('coriqo_msp_usa') // Coriqo named none; the pinned time zone is US

    await page.click('#connect')
    await page.waitForFunction(() => document.getElementById('linked-text').textContent === 'This computer is connected to Coriqo MSP, United States.', { timeout: 30_000, polling: 100 })
      .catch(async (e) => {
        throw new Error(`${e.message}; the page said: "${await page.$eval('#connect-msg', (n) => n.textContent)}"; Coriqo saw ${seen.join(', ')}`)
      })
    expect(coriqo.proofs.length).toBe(1) // the device proved it holds the key, once

    const state = path.join(dataDir, '.byoai', 'shield', 'keys', 'enrollment.json')
    await until(() => existsSync(state), 10_000, 'the Shield to be enrolled')
    expect(JSON.parse(readFileSync(state, 'utf8')).tenant_slug).toBe('coriqo_msp_usa')
    expect(seen).toContain('GET /oauth/authorize')
    expect(clients).toEqual(['https://coriqo.test/shield-client.json']) // the configured client id is what Coriqo is sent
    expect(seen.filter((s) => s === 'POST /v1/enroll').length).toBe(1)

    // The sign-in stays after the link, with its refresh token and the Coriqo it came from, to be renewed.
    // The access token is not kept once linked: a later use renews for one.
    const kept = await worker.evaluate(() => chrome.storage.local.get('coriqo_session').then((v) => v.coriqo_session))
    expect(kept.access_token).toBeUndefined()
    expect(kept.refresh_token).toMatch(/^rt_/)
    expect(kept.base).toBe(base)
    expect(kept.email).toBe('a@b.test')
    expect(kept.expires_at).toBeGreaterThan(Date.now())

    // Linked: the form gives way to the success card, with the dashboard on the Coriqo address in use.
    expect(await page.$eval('#connect-card', (n) => n.hidden)).toBe(true)
    expect(await page.$eval('#dashboard-2', (n) => n.href)).toBe(`${new URL(base).origin}/login?tenant=coriqo_msp_usa&next=%2Fagents%2Fdevices%2Fdev_1`)
    expect(await page.$eval('#linked-device', (n) => n.textContent)).toBe('Device 1 of 1.') // the popup's count
    // "Connect again" brings the form and the picker back without signing out; still signed in, a second
    // press needs no new sign-in, and Shield keeps its identity: the connected card again, never an error.
    await page.click('#connect-again')
    expect(await page.$eval('#connect-card', (n) => n.hidden)).toBe(false)
    const asked = seen.length
    await page.click('#connect')
    await page.waitForFunction(() => document.getElementById('connect-card').hidden
      && !document.getElementById('linked-card').hidden && document.getElementById('connect-msg').textContent === '', { timeout: 30_000, polling: 100 })
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await page.$eval('#connect-msg', (n) => n.textContent)}" / "${await page.$eval('#request-msg', (n) => n.textContent)}"; Coriqo saw ${seen.join(', ')}`) })
    expect(seen.slice(asked).filter((s) => s.startsWith('POST /v1/enroll'))).toEqual([]) // Coriqo asked for nothing
    expect(await page.$eval('#linked-text', (n) => n.textContent)).toBe('This computer is connected to Coriqo MSP, United States.')
  })

  it('stays signed in: an access token about to run out is renewed, no sign-in page', { timeout: 30_000 }, async () => {
    const worker = await (await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
    const before = (await browser.pages()).length
    const rt = await worker.evaluate(async () => {
      const s = (await chrome.storage.local.get('coriqo_session')).coriqo_session
      await chrome.storage.local.set({ coriqo_session: { ...s, expires_at: Date.now() - 1000 } }) // ran out
      return s.refresh_token
    })
    const page = await browser.newPage()
    await page.goto(`chrome-extension://${EXT_ID}/login.html`)
    await page.waitForFunction(() => document.getElementById('step-done').classList.contains('active'), { timeout: 10_000, polling: 100 })
    expect(await page.$eval('#done-email', (n) => n.textContent)).toBe('a@b.test')
    expect(await page.$eval('#linked-card', (n) => n.hidden)).toBe(false) // already connected: the connected state
    expect(coriqo.refreshes.used).toContain(rt)
    const now = await worker.evaluate(() => chrome.storage.local.get('coriqo_session').then((v) => v.coriqo_session))
    expect(now.refresh_token).not.toBe(rt) // rotated and stored
    expect(now.expires_at).toBeGreaterThan(Date.now() + 5 * 60_000)
    expect((await browser.pages()).filter((p) => p.url().includes('/oauth/authorize')).length).toBe(0)
    expect((await browser.pages()).length).toBe(before + 1)
    await page.close()
  })

  it('a renewal Coriqo refuses signs straight back in while Coriqo has an active session', { timeout: 30_000 }, async () => {
    const worker = await (await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
    await worker.evaluate(async () => {
      const s = (await chrome.storage.local.get('coriqo_session')).coriqo_session
      await chrome.storage.local.set({ coriqo_session: { ...s, refresh_token: 'rt_dead', expires_at: Date.now() - 1000 } })
    })
    const page = await browser.newPage()
    await page.goto(`chrome-extension://${EXT_ID}/login.html`)
    // No window: the silent sign-in gets a new session, and the ended note is gone.
    await page.waitForFunction(() => document.getElementById('step-done').classList.contains('active'), { timeout: 15_000, polling: 100 })
    const after = await worker.evaluate(() => chrome.storage.local.get(['coriqo_session', 'coriqo_session_ended']))
    expect(after.coriqo_session?.refresh_token).toBeTruthy()
    expect(after.coriqo_session.refresh_token).not.toBe('rt_dead')
    expect(after.coriqo_session_ended).toBeUndefined()
    expect((await browser.pages()).filter((p) => p.url().includes('/oauth/authorize')).length).toBe(0)
    await page.close()
  })

  it('with nobody signed in to Coriqo, a refused renewal resets quietly to Sign in', { timeout: 40_000 }, async () => {
    const worker = await (await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
    await worker.evaluate(async () => {
      const s = (await chrome.storage.local.get('coriqo_session')).coriqo_session
      await chrome.storage.local.set({ coriqo_session: { ...s, refresh_token: 'rt_dead', expires_at: Date.now() - 1000 } })
    })
    coriqo.signedOut = true
    try {
      const page = await browser.newPage()
      await page.goto(`chrome-extension://${EXT_ID}/login.html`)
      await page.waitForFunction(() => /Signing you back in/.test(document.getElementById('request-msg').textContent), { timeout: 10_000, polling: 100 })
      // The silent attempt gives up, then the page offers Sign in with no error and the note is reset.
      await page.waitForFunction(() => document.getElementById('request-msg').textContent === '' && !document.getElementById('oauth-start').disabled,
        { timeout: 15_000, polling: 100 })
      expect(await page.$eval('#step-request', (n) => n.classList.contains('active'))).toBe(true)
      const after = await worker.evaluate(() => chrome.storage.local.get(['coriqo_session', 'coriqo_session_ended']))
      expect(after.coriqo_session ?? null).toBeNull()
      expect(after.coriqo_session_ended).toBeUndefined()
      await page.close()
    } finally { coriqo.signedOut = false }
  })

  it('an expired session is signed out and removed', { timeout: 30_000 }, async () => {
    const worker = await (await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
    await worker.evaluate(() => chrome.storage.local.set({ coriqo_session: { email: 'a@b.test', tenant_slug: 'x',
      tenants: ['x'], via: 'oauth', access_token: 'old', expires_at: 1 } }))
    const page = await browser.newPage()
    await page.goto(`chrome-extension://${EXT_ID}/login.html`)
    await page.waitForFunction(() => document.getElementById('step-request').classList.contains('active'), { timeout: 10_000, polling: 100 })
    expect(await worker.evaluate(() => chrome.storage.local.get('coriqo_session').then((v) => v.coriqo_session ?? null))).toBeNull()
    await page.close()
  })
  it('skipping sign-in sends nothing, stores no token, and leaves a quiet Sign in entry', { timeout: 90_000 }, async () => {
    const seen = []
    const stub = stubCoriqo(seen, [])
    await new Promise((r) => stub.listen(0, '127.0.0.1', r))
    const skipBrowser = await puppeteer.launch({
      executablePath: chromiumPath(), headless: false,
      args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
        '--user-data-dir=' + path.join(os.tmpdir(), `skip-profile-${Date.now()}`), '--no-first-run'],
    })
    try {
      const worker = await (await skipBrowser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
      await worker.evaluate((b) => chrome.storage.local.set({ coriqo_api_base: b }), `http://127.0.0.1:${stub.address().port}`)
      const stored = () => worker.evaluate(() => chrome.storage.local.get(['coriqo_session', 'coriqo_link', 'coriqo_skipped']))

      // Esc skips
      const page = await skipBrowser.newPage()
      await page.goto(`chrome-extension://${EXT_ID}/login.html`)
      await page.bringToFront()
      await page.waitForSelector('#skip')
      page.keyboard.press('Escape').catch(() => {}) // the page closes itself
      await until(async () => (await stored()).coriqo_skipped, 10_000, 'the skip to be remembered')
      let v = await stored()
      expect(v.coriqo_session).toBeUndefined()
      expect(v.coriqo_link).toBeUndefined()
      expect(seen).toEqual([]) // no call to Coriqo of any kind

      // the button skips too (the page may close itself)
      await worker.evaluate(() => chrome.storage.local.remove('coriqo_skipped'))
      const page2 = await skipBrowser.newPage()
      await page2.goto(`chrome-extension://${EXT_ID}/login.html`)
      await page2.bringToFront()
      page2.click('#skip').catch(() => {})
      await until(async () => (await stored()).coriqo_skipped, 10_000, 'the Skip button to be remembered')
      expect(seen).toEqual([])

      // the popup now offers a quiet Sign in, never an automatic one
      const popup = await skipBrowser.newPage()
      await popup.goto(`chrome-extension://${EXT_ID}/popup.html`)
      await popup.waitForFunction(() => document.getElementById('connect-coriqo').textContent === 'Sign in', { timeout: 10_000, polling: 100 })
      expect(await popup.$eval('#coriqo-line', (n) => n.textContent)).toMatch(/Not signed in/)
      v = await stored()
      expect(v.coriqo_session).toBeUndefined()
      expect(seen).toEqual([])
    } finally {
      await skipBrowser.close()
      stub.close()
    }
  })
})
