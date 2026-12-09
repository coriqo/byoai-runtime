/**
 * Real-browser test: after signing in from the extension with a paired Shield, this computer is linked
 * straight away, asking only when there is a real choice (several workspaces, the plan's device limit),
 * and an address Shield's person has not allowed yet waits instead of failing.
 */
import { describe, expect, it, afterEach } from 'vitest'
import puppeteer from 'puppeteer-core'
import { spawn, execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { REPO, chromiumPath, pythonPath, skipReason, waitForServer } from './env.mjs'
import { nativeHostProfile, stubCoriqo } from './coriqo-stub.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const EXT_ID = 'jbbongpiablbbmfflcaafjbeejeododc'
const SKIP = skipReason()
if (SKIP) console.warn(`[ext-test] autolink: skipped — ${SKIP}`)

// Every waitForFunction polls on a timer (polling: 100). Headed Chrome stops requestAnimationFrame while the
// screen is locked or the window is covered, so the default rAF polling would never check again.
let live = []
afterEach(async () => {
  for (const c of live) { await c.browser?.close?.().catch(() => {}); c.shield?.kill?.(); c.coriqo?.close() }
  live = []
})

// A fresh Shield, stub Coriqo and browser; paired, at the sign-in page. `allowHost: false` leaves the
// Coriqo address off BYOAI_CORIQO_LINK_HOSTS (an unmanaged computer).
// `enrolled`: Shield's data already holds an enrolment in that workspace (this computer was connected
// before the extension's storage was emptied).
async function setup({ userinfo, deviceLimit = 1, allowHost = true, enrolled = null, queueFull = false, grantDelayMs = 0, roleRequired = false } = {}) {
  const seen = []
  const ctx = {}
  live.push(ctx)
  ctx.coriqo = stubCoriqo(seen, [], { userinfo, deviceLimit, grantDelayMs, roleRequired })
  await new Promise((r) => ctx.coriqo.listen(0, '127.0.0.1', r))
  const host = `127.0.0.1:${ctx.coriqo.address().port}`
  const port = 19200 + Math.floor(Math.random() * 600)
  const dataDir = mkdtempSync(path.join(os.tmpdir(), 'autolink-data-'))
  if (enrolled) {
    const keys = path.join(dataDir, '.byoai', 'shield', 'keys')
    mkdirSync(keys, { recursive: true })
    writeFileSync(path.join(keys, 'enrollment.json'), JSON.stringify({ device_id: 'dev-already-1',
      coriqo_base_url: `http://${host}`, enrolled_at: '2026-12-01T00:00:00Z', tenant_slug: enrolled }))
  }
  if (queueFull) { // this hour's quota of new link requests is used up: Shield answers 429 refused
    const keys = path.join(dataDir, '.byoai', 'shield', 'keys')
    mkdirSync(keys, { recursive: true })
    const now = Math.floor(Date.now() / 1000)
    writeFileSync(path.join(keys, 'coriqo_link_rate.json'), JSON.stringify(Array.from({ length: 10 }, () => now)))
  }
  const env = { ...process.env, HOME: dataDir, BYOAI_SHIELD_NO_LINK_PROMPT: '1' }
  delete env.BYOAI_CORIQO_LINK_HOSTS
  if (allowHost) env.BYOAI_CORIQO_LINK_HOSTS = host
  ctx.shield = spawn(pythonPath(), ['-m', 'byoai.integrations.shield', path.join(dataDir, 'captures.jsonl'), '--port', String(port)],
    { cwd: REPO, stdio: 'ignore', env })
  await waitForServer(port)
  ctx.browser = await puppeteer.launch({
    executablePath: chromiumPath(), headless: false,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
      '--user-data-dir=' + nativeHostProfile(dataDir, EXT_ID, 'autolink-profile'), '--no-first-run'],
  })
  const worker = await (await ctx.browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })).worker()
  await worker.evaluate((p, b) => chrome.storage.local.set({ endpoint: `http://127.0.0.1:${p}/api/browser`, coriqo_api_base: b,
    coriqo_client_id: 'https://coriqo.test/shield-client.json' }), port, `http://${host}`)
  const popup = await ctx.browser.newPage()
  await popup.goto(`chrome-extension://${EXT_ID}/popup.html`)
  await popup.waitForFunction(() => document.getElementById('state-title').textContent !== 'Checking Shield', { timeout: 10_000, polling: 100 })
  const page = await ctx.browser.newPage()
  const shieldLinks = [] // link requests this page sent to Shield
  page.on('request', (r) => { if (new URL(r.url()).pathname === '/api/coriqo/link') shieldLinks.push(r.url()) })
  await page.emulateTimezone('America/New_York')
  await popup.close()
  await page.goto(`chrome-extension://${EXT_ID}/login.html`)
  await page.bringToFront()
  await page.waitForSelector('#oauth-start', { visible: true, timeout: 10_000 })
  await page.click('#oauth-start')
  await page.waitForFunction(() => document.getElementById('step-done').classList.contains('active'), { timeout: 30_000, polling: 100 })
    .catch(async (e) => { throw new Error(`${e.message} (sign-in); the page said: "${await page.$eval('#request-msg', (n) => n.textContent)}"; Coriqo saw ${seen.join(', ')}`) })
  await page.bringToFront()
  const enrols = () => seen.filter((s) => s === 'POST /v1/enroll').length
  const say = () => page.$eval('#connect-msg', (n) => n.textContent)
  return { page, worker, seen, enrols, say, dataDir, host, shieldLinks }
}

const ONE = { sub: 'u1', email: 'a@b.test', tenant_slug: 'coriqo_msp_usa', tenants: ['coriqo_msp_usa'] }
const linkedTo = (page, text) => page.waitForFunction((t) => document.getElementById('linked-text').textContent === t,
  { timeout: 30_000, polling: 100 }, text)

describe.skipIf(SKIP)('linking right after sign-in (real browser)', () => {
  it('one workspace: linked with no Connect press, then the tab closes itself', { timeout: 120_000 }, async () => {
    const { page, enrols, say } = await setup({ userinfo: ONE })
    await linkedTo(page, 'This computer is connected to Coriqo MSP, United States.')
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    expect(enrols()).toBe(1)
    expect(await page.$eval('#closing', (n) => n.hidden)).toBe(false)
    await new Promise((resolve, reject) => { page.once('close', resolve); setTimeout(() => reject(new Error('the tab did not close')), 15_000) })
  })

  it('closing the sign-in page mid-link: the link still finishes, and the welcome page says so', { timeout: 120_000 }, async () => {
    const { page, worker, seen, enrols } = await setup({ userinfo: ONE, grantDelayMs: 3000 })
    const welcome = await page.browser().newPage()
    await welcome.goto(`chrome-extension://${EXT_ID}/welcome.html`)
    // Coriqo is still deciding the grant: the job runs in the worker, and the other pages say "Connecting".
    await welcome.waitForFunction(() => document.getElementById('connect-coriqo').textContent === 'Connecting…', { timeout: 10_000, polling: 100 })
    expect(seen.filter((s) => s === 'POST /v1/enroll/self')).toEqual([]) // not answered yet
    await page.close()
    await welcome.waitForFunction(() => document.getElementById('coriqo-status').textContent
      === 'Connected to Coriqo: Coriqo MSP, United States. Device 1 of 1.', { timeout: 30_000, polling: 100 })
    expect(await welcome.$eval('#connect-coriqo', (b) => b.textContent)).toBe('Manage Coriqo connection')
    expect(enrols()).toBe(1)
    const job = await worker.evaluate(() => chrome.storage.local.get('coriqo_link_job').then((v) => v.coriqo_link_job))
    expect(job.state).toBe('done')
  })

  it('several workspaces and no preference: asks, then links the one picked', { timeout: 120_000 }, async () => {
    const { page, enrols, say } = await setup({ userinfo: { sub: 'u1', email: 'a@b.test', tenants: ['coriqo_msp_usa', 'coriqo_msp_uk'] } })
    await page.waitForFunction(() => /Choose the workspace/.test(document.getElementById('connect-msg').textContent), { timeout: 10_000, polling: 100 })
    expect(enrols()).toBe(0)
    expect(await page.$eval('#tenant-field', (n) => n.open)).toBe(true)
    await page.click('#tenants input[value=coriqo_msp_uk]')
    await linkedTo(page, 'This computer is connected to Coriqo MSP, United Kingdom.')
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    expect(enrols()).toBe(1)
  })

  it('over the plan\'s devices: shows the limit and leaves Connect', { timeout: 120_000 }, async () => {
    const { page, enrols } = await setup({ userinfo: ONE, deviceLimit: 0 })
    await page.waitForFunction(() => /device limit is reached/.test(document.getElementById('connect-msg').textContent), { timeout: 30_000, polling: 100 })
    expect(enrols()).toBe(0)
    expect(await page.$eval('#connect', (b) => b.disabled)).toBe(false)
    expect(await page.$eval('#limit-help', (n) => n.hidden)).toBe(false)
  })

  it('a role that may not link: says why and keeps the sign-in', { timeout: 120_000 }, async () => {
    const { page, enrols, say } = await setup({ userinfo: ONE, roleRequired: true })
    await page.waitForFunction(() => /needs the shield:manage role/.test(document.getElementById('connect-msg').textContent), { timeout: 30_000, polling: 100 })
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    expect(enrols()).toBe(0)
    expect(await page.evaluate(() => new Promise((r) => chrome.storage.local.get('coriqo_session', (v) => r(v.coriqo_session?.via === 'oauth'))))).toBe(true)
  })

  it('an address not allowed yet waits, and links once the person here allows it', { timeout: 120_000 }, async () => {
    const { page, enrols, say, dataDir, host } = await setup({ userinfo: ONE, allowHost: false })
    await page.waitForFunction(() => document.getElementById('connect-msg').textContent
      === "Awaiting approval to connect to Coriqo MSP, United States. Your administrator needs to allow this Coriqo address on this computer. You'll be connected as soon as they do.", { timeout: 30_000, polling: 100 })
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    expect(await say()).not.toContain(host) // never the raw address in the main line
    expect(await page.$eval('#it-help-text', (n) => n.textContent)).toContain(`byoai-shield link-host allow ${host}`)
    const popup = await page.browser().newPage()
    await popup.goto(`chrome-extension://${EXT_ID}/popup.html`)
    await popup.waitForFunction(() => /^Awaiting approval/.test(document.getElementById('coriqo-line').textContent), { timeout: 10_000, polling: 100 })
    await popup.close()
    await page.bringToFront()
    expect(enrols()).toBe(0)
    // The person at this computer allows it (the terminal path; the console and macOS prompt do the same).
    const out = execFileSync(pythonPath(), ['-c', 'import sys; from byoai.integrations.shield import main; sys.argv=["byoai-shield", "link-host", "allow", sys.argv[1]]; main()', host],
      { env: { ...process.env, HOME: dataDir }, encoding: 'utf8' })
    expect(out).toMatch(/Allowed/)
    await linkedTo(page, 'This computer is connected to Coriqo MSP, United States.')
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    expect(enrols()).toBe(1)
  })

  it('the page closed while awaiting approval: the worker keeps waiting and links once allowed', { timeout: 120_000 }, async () => {
    const { page, worker, enrols, say, dataDir, host } = await setup({ userinfo: ONE, allowHost: false })
    await page.waitForFunction(() => /^Awaiting approval/.test(document.getElementById('connect-msg').textContent), { timeout: 30_000, polling: 100 })
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    const wait = await worker.evaluate(async () => ({
      kept: (await chrome.storage.local.get('coriqo_link_wait')).coriqo_link_wait,
      alarm: await chrome.alarms.get('coriqo-link-wait'),
    }))
    expect(wait.kept.tenant).toBe('coriqo_msp_usa')
    expect(wait.kept.until).toBeGreaterThan(Date.now() + 23 * 60 * 60 * 1000) // a day, not the page's half hour
    expect(JSON.stringify(wait.kept)).not.toMatch(/secret/i) // the pairing secret is read again, never kept here
    expect(wait.alarm?.periodInMinutes).toBe(0.5)
    await page.close() // nobody is watching from here on
    await worker.evaluate(() => linkWaitTick()) // still pending: nothing sent
    expect(enrols()).toBe(0)
    execFileSync(pythonPath(), ['-c', 'import sys; from byoai.integrations.shield import main; sys.argv=["byoai-shield", "link-host", "allow", sys.argv[1]]; main()', host],
      { env: { ...process.env, HOME: dataDir }, encoding: 'utf8' })
    await worker.evaluate(() => linkWaitTick()) // what the next half-minute alarm does
    const after = await worker.evaluate(async () => ({
      link: (await chrome.storage.local.get('coriqo_link')).coriqo_link,
      left: await chrome.storage.local.get(['coriqo_link_wait', 'coriqo_link_pending']),
      alarm: await chrome.alarms.get('coriqo-link-wait'),
    }))
    expect(after.link?.tenant).toBe('coriqo_msp_usa')
    expect(after.left).toEqual({})
    expect(after.alarm).toBeUndefined()
    expect(enrols()).toBe(1)
  })

  it('too many requests waiting: one plain line, Shield\'s answer under For IT, nothing connected', { timeout: 120_000 }, async () => {
    const { page, enrols, say, host } = await setup({ userinfo: ONE, allowHost: false, queueFull: true })
    await page.waitForFunction(() => document.getElementById('connect-msg').textContent
      === 'Too many connection requests are waiting on this computer. Ask its administrator to clear them, then try again.',
    { timeout: 30_000, polling: 100 })
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    expect(await say()).not.toContain('too many pending requests') // never Shield's raw error in the main line
    expect(await page.$eval('#it-help', (n) => n.hidden)).toBe(false)
    const forIt = await page.$eval('#it-help-text', (n) => n.textContent)
    expect(forIt).toContain('too many pending requests')
    expect(forIt).toContain(host)
    expect(await page.$eval('#awaiting-pill', (n) => n.hidden)).toBe(true)
    expect(await page.$eval('#connect', (b) => b.disabled)).toBe(false)
    expect(enrols()).toBe(0)
  })

  it('Shield already enrolled and the extension\'s storage empty: the connected card, no Connect, no link request', { timeout: 120_000 }, async () => {
    const { page, worker, seen, say, shieldLinks } = await setup({ userinfo: ONE, enrolled: 'coriqo_msp_usa' })
    await linkedTo(page, 'This computer is connected to Coriqo MSP, United States.')
      .catch(async (e) => { throw new Error(`${e.message}; the page said: "${await say()}"`) })
    await page.click('#stay-open') // connected after sign-in: the tab would close itself; keep it to look
    await new Promise((r) => setTimeout(r, 1500)) // room for any auto-link that should not happen
    expect(await page.$eval('#connect-card', (n) => n.hidden)).toBe(true)
    expect(await page.$eval('#linked-card', (n) => n.hidden)).toBe(false)
    expect(await page.$eval('#page-title', (n) => n.textContent)).toBe('Shield is connected')
    expect(await say()).toBe('')
    expect(await page.$eval('#dashboard-2', (a) => a.href)).toContain('dev-already-1')
    expect(seen.filter((s) => s.startsWith('POST /v1/enroll'))).toEqual([]) // Coriqo asked for nothing
    expect(shieldLinks).toEqual([])
    const link = await worker.evaluate(() => chrome.storage.local.get('coriqo_link').then((v) => v.coriqo_link))
    expect(link).toMatchObject({ tenant: 'coriqo_msp_usa', device_id: 'dev-already-1', connected: true })
    const popup = await page.browser().newPage()
    await popup.goto(`chrome-extension://${EXT_ID}/popup.html`)
    await popup.waitForFunction(() => document.getElementById('coriqo-line').textContent
      === 'Connected to Coriqo: Coriqo MSP, United States.', { timeout: 10_000, polling: 100 })
    await popup.close()
  })

  it('an emptied extension sees Shield\'s enrolment in the popup before any sign-in', { timeout: 120_000 }, async () => {
    const { page, worker } = await setup({ userinfo: ONE, enrolled: 'coriqo_msp_usa' })
    await worker.evaluate(() => chrome.storage.local.remove(['coriqo_link', 'coriqo_session']))
    const popup = await page.browser().newPage()
    await popup.goto(`chrome-extension://${EXT_ID}/popup.html`)
    await popup.waitForFunction(() => /^Connected to Coriqo/.test(document.getElementById('coriqo-line').textContent), { timeout: 10_000, polling: 100 })
    expect(await popup.$eval('#coriqo-line', (n) => n.textContent)).not.toMatch(/isn't linked/)
    await popup.close()
  })
})
