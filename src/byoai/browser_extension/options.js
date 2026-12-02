/**
 * Settings: the rarely-changed controls that used to sit in the popup's
 * Details section. Capture on/off, the Shield address, and this install's id.
 */
const el = (id) => document.getElementById(id)
const { FALLBACK_ENDPOINT, baseOf, withTimeout, send } = globalThis.ShieldCommon
const host = (endpoint) => { try { return new URL(endpoint).host } catch { return endpoint } }
const flash = (button, text, ms = 1200) => {
  const label = button.textContent
  button.textContent = text
  setTimeout(() => { button.textContent = label }, ms)
}

async function renderCapture() {
  const asked = await withTimeout(send({ type: 'agent.getConsent' }), 3000).catch(() => null)
  const on = asked ? !!asked.granted
    : (await chrome.storage.local.get('consent')).consent?.version === globalThis.SHIELD_CONSENT_VERSION
  el('capture-state').textContent = on ? 'Capture is on' : 'Capture is off'
  el('turn-off').hidden = !on
  el('turn-on').hidden = on
  el('capture-note').textContent = on
    ? 'Turning capture off stops recording and removes anything still waiting to be sent.'
    : 'Shield is not recording anything from this browser.'
  return on
}

async function renderEndpoint() {
  const r = await withTimeout(send({ type: 'agent.getEndpoint' }), 1500).catch(() => null)
  const endpoint = r?.endpoint || FALLBACK_ENDPOINT
  el('addr').textContent = host(endpoint)
  el('addr').title = baseOf(endpoint)
  el('endpoint').value = endpoint
  if (r?.managed) { // an administrator who set the port owns it
    el('addr-note').textContent = `Set by ${r.managedBy || 'your administrator'}.`
  }
}

const REKOR_ORIGIN = 'https://rekor.sigstore.dev/*'

async function renderRekor() {
  const r = await withTimeout(send({ type: 'agent.rekorStatus' }), 3000).catch(() => null)
  if (!r || r.error) return
  if (r.managedOff) { el('rekor-section').hidden = true; return }
  el('rekor-on').checked = r.on && r.permission
  // Turned on by the organization: the switch only asks for the permission, it cannot turn it off.
  el('rekor-on').disabled = !!r.managedOn && r.permission
  const msg = el('rekor-msg')
  msg.className = 'msg'
  if (r.shield) msg.textContent = 'The Shield app on this computer timestamps its own records, so this browser does not.'
  else if (r.managedOn && !r.permission) msg.textContent = 'Your organization turned this on. Switch it on to allow rekor.sigstore.dev.'
  else if (r.managedOn) msg.textContent = r.lastAt ? `Turned on by your organization. Last timestamp ${new Date(r.lastAt).toLocaleString()}.` : 'Turned on by your organization.'
  else if (r.on && !r.permission) msg.textContent = 'Off: permission to reach rekor.sigstore.dev was not given.'
  else if (r.on && r.lastError) { msg.className = 'msg bad'; msg.textContent = 'The last try failed. It is tried again later.' }
  else if (r.on && r.lastAt) msg.textContent = `Last timestamp ${new Date(r.lastAt).toLocaleString()}.`
  else msg.textContent = ''
}

/*
 * Broad mode (discovery.js): shown only when an administrator set discovery_mode to "broad". The permission for
 * every site is asked only from the Allow click; the list is what this browser spotted, kept on this computer.
 */
async function renderDiscovery() {
  const r = await withTimeout(send({ type: 'agent.discoveryStatus' }), 5000).catch(() => null)
  const status = r && !r.error ? r.status : null
  const broad = !!(status && status.mode === 'broad')
  // Broad mode is off but the all-sites permission is still held: offer to give it back.
  el('discovery-leftover').hidden = broad || !(status && status.holds_permission)
  el('discovery-section').hidden = !broad
  if (!broad) return
  el('discovery-ask').hidden = !status.needs_permission
  const msg = el('discovery-msg')
  msg.className = status.error ? 'msg bad' : 'msg'
  msg.textContent = status.error ? status.error
    : status.needs_permission ? 'Chrome will ask to let Shield read and change data on all sites. Shield uses it only to spot AI tools by the shape of their requests.'
      : status.on ? '' : 'Turn capture on to start.'
  const rows = Object.values(r.discovered || {}).sort((a, b) => b.last_seen - a.last_seen)
  const list = el('discovery-list')
  list.replaceChildren()
  el('discovery-empty').hidden = !status.on || rows.length > 0
  const words = { request_shape: 'request', stream_shape: 'reply stream' }
  for (const d of rows) {
    const row = Object.assign(document.createElement('div'), { className: 'row' })
    const label = Object.assign(document.createElement('span'), { className: 'label', textContent: d.domain })
    const value = Object.assign(document.createElement('span'), { className: 'value' })
    value.textContent = `first seen ${new Date(d.first_seen).toLocaleDateString()} · ${d.signal.map((s) => words[s] || s).join(' + ')}${d.model ? ` · ${d.model}` : ''}`
    row.append(label, value)
    list.append(row)
  }
}

/* Save this browser's receipts as the file `coriqo-verify receipts` reads: no download permission, just a link. */
async function exportReceipts() {
  const msg = el('export-msg')
  msg.className = 'msg'
  const r = await withTimeout(send({ type: 'agent.exportReceipts' }), 5000).catch(() => null)
  if (!r || r.error || !Array.isArray(r.receipts)) { msg.className = 'msg bad'; msg.textContent = 'Could not read the receipts. Try again.'; return }
  if (!r.receipts.length) { msg.textContent = 'No receipts yet: one is made each time Shield stops, replaces or warns.'; return }
  const file = r
  const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `coriqo-receipts-${new Date().toISOString().slice(0, 10)}.json`
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 10000)
  msg.textContent = `Saved ${r.receipts.length} receipt${r.receipts.length === 1 ? '' : 's'}. This browser's key: ${r.browser_public_key}`
}

document.addEventListener('DOMContentLoaded', () => {
  el('version').textContent = `v${chrome.runtime.getManifest?.().version ?? ''}`
  el('ext-id').textContent = chrome.runtime.id
  try { el('ext-origin').textContent = new URL(chrome.runtime.getURL('')).origin } catch { /* not shown */ }
  renderCapture()
  renderEndpoint()
  renderRekor()
  renderDiscovery()
  el('discovery-remove').addEventListener('click', async () => {
    try { await chrome.permissions.remove({ origins: [globalThis.SHIELD_DISCOVERY.ALL_URLS] }) } catch { /* kept */ }
    renderDiscovery()
  })
  el('discovery-allow').addEventListener('click', async () => {
    // From this click only (Chrome needs a user gesture); the worker sets up on permissions.onAdded too.
    try { await chrome.permissions.request({ origins: [globalThis.SHIELD_DISCOVERY.ALL_URLS] }) } catch { /* refused */ }
    renderDiscovery()
  })
  el('rekor-on').addEventListener('change', async () => {
    const want = el('rekor-on').checked
    let on = false
    // Asked only here, from the person's click: never at install.
    try {
      if (want) on = await chrome.permissions.request({ origins: [REKOR_ORIGIN] })
      else await chrome.permissions.remove({ origins: [REKOR_ORIGIN] })
    } catch { on = false }
    await globalThis.ShieldSiteGrants.note(REKOR_ORIGIN, on)
    await withTimeout(send({ type: 'agent.setRekorAnchor', on }), 3000).catch(() => null)
    renderRekor()
  })
  el('export-receipts').addEventListener('click', exportReceipts)
  chrome.storage.local.get('badge_count').then((v) => { el('badge-count').checked = v.badge_count !== false }).catch(() => {})
  el('badge-count').addEventListener('change', () => {
    chrome.storage.local.set({ badge_count: el('badge-count').checked }) // the icon updates on the next chat page load or send
  })

  el('turn-off').addEventListener('click', async () => {
    const done = await withTimeout(send({ type: 'agent.setConsent', granted: false }), 5000).catch(() => null)
    const stillOn = await renderCapture() // shows the real state, even if the reply was slow
    if (stillOn && !(done && !done.error)) flash(el('turn-off'), 'Could not turn off, try again', 2500)
  })
  el('turn-on').addEventListener('click', () => { location.href = chrome.runtime.getURL('welcome.html') })
  el('change-addr').addEventListener('click', () => { el('change-box').hidden = false; el('endpoint').focus() })
  el('copy-addr').addEventListener('click', () => { navigator.clipboard.writeText(el('addr').title); flash(el('copy-addr'), 'Copied') })
  el('copy-id').addEventListener('click', () => { navigator.clipboard.writeText(chrome.runtime.id); flash(el('copy-id'), 'Copied') })
  el('save').addEventListener('click', async () => {
    const msg = el('msg')
    const r = await send({ type: 'agent.setEndpoint', endpoint: el('endpoint').value.trim() })
    msg.className = `msg ${r && r.ok ? 'ok' : 'bad'}`
    msg.textContent = r && r.ok ? 'Saved.' : (r?.error || 'That is not a Shield address on this Mac.')
    if (r && r.ok) renderEndpoint()
  })
})
