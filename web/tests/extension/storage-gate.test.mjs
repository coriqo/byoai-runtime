/**
 * Content scripts and chrome.storage.local, which holds the Coriqo sign-in (refresh token).
 *  - storage-gate.js (the worker's answer to 'cs.storage.*'): only each script's allowlisted keys, never a token.
 *  - No content script, nor any file loaded with one, touches chrome.storage.local itself.
 *  - The worker and the session-writing pages close storage.local to content scripts (TRUSTED_CONTEXTS).
 *  - In a real browser: a content script reads nothing from chrome.storage.local, and the worker's
 *    answer to it has no session.
 */
import { afterAll, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import puppeteer from 'puppeteer-core'
import { REPO, chromiumPath, skipReason } from './env.mjs'
import { STORAGE_GATE as G } from './port.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')

function local(init) {
  const data = { ...init }
  return {
    data,
    get: async (keys) => Object.fromEntries([].concat(keys).filter((k) => k in data).map((k) => [k, data[k]])),
    set: async (o) => { Object.assign(data, o) },
  }
}
const SESSION = { access_token: 'at_secret', refresh_token: 'rt_secret', email: 'a@b.test', tenant_slug: 'acme_usa' }
const ALL = {
  coriqo_session: SESSION, shield_browser_pair: { secret: 's' }, pinned_shield: 'k', coriqo_browser_device: { device_id: 'd' },
  consent: { version: 3 }, shield_policy: { mode: 'redact' }, paused_apps: {}, coriqo_link: { tenant: 'acme_usa', device_id: 'x' },
  account_rows: [], nudge_dismissed: {}, discovery_status: { mode: 'broad' }, ai_discovered: {}, discovered_nudge_dismissed: {},
}

describe('storage-gate: what the worker hands a content script', () => {
  it('answers each scope with its allowlisted keys only', async () => {
    const st = local(ALL)
    const relay = await G.handle({ type: 'cs.storage.get', scope: 'relay', keys: Object.keys(ALL) }, st)
    expect(Object.keys(relay.values).sort()).toEqual([...G.READ.relay].sort())
    expect(relay.values.coriqo_link).toBe(true) // linked or not, never the record
    const reader = await G.handle({ type: 'cs.storage.get', scope: 'reader', keys: Object.keys(ALL) }, st)
    expect(Object.keys(reader.values)).toEqual(['shield_policy'])
    const disc = await G.handle({ type: 'cs.storage.get', scope: 'discover', keys: Object.keys(ALL) }, st)
    expect(Object.keys(disc.values).sort()).toEqual([...G.READ.discover].sort())
  })

  it('refuses token and secret keys, unknown scopes and no scope', async () => {
    const st = local(ALL)
    for (const scope of ['relay', 'reader', 'discover', 'popup', undefined, '__proto__', 'constructor']) {
      const r = await G.handle({ type: 'cs.storage.get', scope, keys: ['coriqo_session', 'shield_browser_pair', 'pinned_shield', 'coriqo_browser_device'] }, st)
      expect(r).toEqual({ values: {} })
      const all = await G.handle({ type: 'cs.storage.get', scope }, st)
      expect(JSON.stringify(all)).not.toMatch(/secret|rt_|at_/)
    }
    for (const list of Object.values(G.READ)) for (const k of list) expect(k).not.toMatch(/session|token|secret|pair|key/i)
  })

  it('writes only a scope\'s dismissed-notice key, with day values', async () => {
    const st = local(ALL)
    expect(await G.handle({ type: 'cs.storage.set', scope: 'relay', values: { nudge_dismissed: { claude: '2026-12-03' } } }, st)).toEqual({ ok: true })
    expect(st.data.nudge_dismissed).toEqual({ claude: '2026-12-03' })
    expect(await G.handle({ type: 'cs.storage.set', scope: 'discover', values: { discovered_nudge_dismissed: { 'x.ai': '2026-12-03' } } }, st)).toEqual({ ok: true })
    for (const bad of [
      { scope: 'relay', values: { coriqo_session: { access_token: 'evil' } } },
      { scope: 'relay', values: { discovered_nudge_dismissed: {} } },
      { scope: 'reader', values: { nudge_dismissed: {} } },
      { scope: 'relay', values: { nudge_dismissed: { claude: 'not a day' } } },
      { scope: 'relay', values: { nudge_dismissed: {}, consent: { version: 3 } } },
      { scope: 'relay', values: {} },
    ]) expect(await G.handle({ type: 'cs.storage.set', ...bad }, st)).toEqual({ error: 'not allowed' })
    expect(st.data.coriqo_session).toEqual(SESSION)
  })

  it('passes on changes to readable keys only, the link as a flag', () => {
    expect(G.filterChanges({ coriqo_session: { newValue: SESSION } })).toBeNull()
    expect(G.filterChanges({ local_counts: { newValue: {} } })).toBeNull()
    expect(G.filterChanges({ coriqo_session: { newValue: SESSION }, coriqo_link: { newValue: { device_id: 'x' } }, shield_policy: { newValue: { mode: 'block' } } }))
      .toEqual({ coriqo_link: { newValue: true }, shield_policy: { newValue: { mode: 'block' } } })
  })
})

describe('content scripts never touch chrome.storage.local', () => {
  const manifest = JSON.parse(read('manifest.json'))
  const listed = (src) => [...src.matchAll(/'([\w-]+\.js)'/g)].map((m) => m[1])
  const files = new Set([
    ...manifest.content_scripts.flatMap((c) => c.js),
    // Registered at run time: admin-added sites (extra-sites.js) and broad mode (discovery.js).
    ...['extra-sites.js', 'discovery.js'].flatMap((f) => listed(read(f).match(/const (MAIN|ISO)_JS = \[[^\]]*\]/g).join('\n'))),
  ])
  const code = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1')

  it('covers every content-script file, static and registered', () => {
    for (const f of ['content-relay.js', 'shield-account-reader.js', 'discover-relay.js', 'consent.js', 'shield-nudge.js']) expect(files.has(f)).toBe(true)
  })
  it.each([...new Set([
    ...JSON.parse(read('manifest.json')).content_scripts.flatMap((c) => c.js),
    'shield-ai-shapes.js', 'discover-main.js', 'discovery.js', 'discover-relay.js',
  ])])('%s', (f) => {
    expect(files.has(f)).toBe(true)
    const src = code(read(f))
    expect(src).not.toMatch(/storage\s*\.\s*local|storage\s*\[\s*['"]local['"]\s*\]/)
    expect(src).not.toMatch(/coriqo_session|refresh_token|access_token/)
  })

  it('the worker and the pages that write the session close storage.local to content scripts', () => {
    expect(read('coriqo-link.js')).toMatch(/setAccessLevel\?\.\(\{ accessLevel: 'TRUSTED_CONTEXTS' \}\)/)
    expect(read('background.js')).toMatch(/importScripts\('storage-gate\.js'\)[\s\S]*closeStorageToContentScripts\(chrome\)/)
    for (const page of ['login.js', 'popup.js', 'dashboard.js']) expect(read(page)).toMatch(/closeStorageToContentScripts\(\)/)
    expect(Number(manifest.minimum_chrome_version)).toBeGreaterThanOrEqual(120)
  })
})

const SKIP = skipReason()
if (SKIP) console.warn(`[ext-test] storage-gate: real browser skipped — ${SKIP}`)

describe.skipIf(SKIP)('storage-gate in a real browser', () => {
  let browser, server
  afterAll(async () => { await browser?.close?.(); server?.close() })

  it('a content script reads nothing from chrome.storage.local, and the worker gives it no session', { timeout: 60_000 }, async () => {
    server = http.createServer((_q, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<!doctype html><title>t</title>') })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    browser = await puppeteer.launch({
      executablePath: chromiumPath(), headless: false,
      args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
        '--user-data-dir=' + path.join(os.tmpdir(), `ext-gate-${Date.now()}`), '--no-first-run'],
    })
    const target = await browser.waitForTarget((t) => t.type() === 'service_worker', { timeout: 15_000 })
    const sw = await target.worker()
    const page = await browser.newPage()
    await page.goto(`http://127.0.0.1:${server.address().port}/`)
    const got = await sw.evaluate(async (url) => {
      await chrome.storage.local.set({ coriqo_session: { refresh_token: 'rt_secret', email: 'a@b.test' },
        coriqo_link: { tenant: 'acme', device_id: 'd' }, shield_policy: { mode: 'redact' } })
      const [tab] = await chrome.tabs.query({ url: url + '*' })
      // executeScript's func runs in the isolated world: the same context as a content script.
      const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: async () => {
        let direct
        try { direct = { keys: Object.keys((await chrome.storage.local.get(null)) || {}) } } catch (e) { direct = { error: String(e && e.message || e) } }
        const viaWorker = await chrome.runtime.sendMessage({ type: 'cs.storage.get', scope: 'relay', keys: ['coriqo_session', 'coriqo_link', 'shield_policy'] })
        return { direct, viaWorker }
      } })
      return res.result
    }, `http://127.0.0.1:${server.address().port}/`)
    expect(got.direct.keys ?? []).toEqual([])
    expect(got.direct.error || '').not.toMatch(/rt_secret/)
    expect(got.viaWorker.values).toEqual({ coriqo_link: true, shield_policy: { mode: 'redact' } })
    expect(JSON.stringify(got)).not.toMatch(/rt_secret/)
  })
})
