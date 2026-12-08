/**
 * Welcome page: the consent step. Choosing "Agree" tells the service worker to
 * start capture; "Not now" leaves it off. Nothing else happens on this page.
 */
const el = (id) => document.getElementById(id)

// This install's own address, as Shield lists it for approval (never a name it claims).
try { el('ext-origin').textContent = new URL(chrome.runtime.getURL('')).origin } catch { /* page still works */ }

async function choose(granted) {
  el('err').hidden = true
  try {
    const reply = await chrome.runtime.sendMessage({ type: 'agent.setConsent', granted })
    if (!reply || reply.error) throw new Error(reply?.error || 'no reply')
  } catch {
    el('err').hidden = false
    return
  }
  el('ask').hidden = true
  if (granted) el('coriqo').before(el('on')) // the try-it panel first, the optional sign-in after
  el(granted ? 'on' : 'off').hidden = false
}

el('copy-sample').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(el('sample').textContent)
    el('copied').hidden = false
  } catch { /* the text is on screen to copy by hand */ }
})

el('agree').addEventListener('click', () => choose(true))
el('decline').addEventListener('click', () => choose(false))

el('connect-coriqo').addEventListener('click', () => chrome.tabs.create({ url: chrome.runtime.getURL('login.html') }))

// The Coriqo button says where this computer stands, and follows a sign-in or link made from another tab
// (the sign-in page closes itself when done, landing the person back here). Read from storage only.
async function renderCoriqo() {
  try {
    const L = globalThis.CoriqoLink
    const J = globalThis.CoriqoLinkJob
    const s = await chrome.storage.local.get(['coriqo_session', 'coriqo_link', J.JOB_KEY])
    const btn = el('connect-coriqo')
    const status = el('coriqo-status')
    const who = s.coriqo_session?.email ? ` as ${s.coriqo_session.email}` : ''
    const summary = s.coriqo_link && L.linkSummary(s.coriqo_link)
    btn.disabled = false
    if (summary) {
      status.textContent = summary
      btn.textContent = 'Manage Coriqo connection'
    } else if (s.coriqo_session && J.isRunning(s[J.JOB_KEY])) {
      status.textContent = `Signed in${who}. Connecting this computer…`
      btn.textContent = 'Connecting…'
      btn.disabled = true
    } else if (s.coriqo_session) {
      status.textContent = `Signed in${who}. This computer isn't connected yet.`
      btn.textContent = 'Connect this computer'
    } else {
      status.textContent = ''
      btn.textContent = 'Sign in and connect this computer'
    }
    status.hidden = !status.textContent
  } catch { /* the button keeps its first label */ }
}
renderCoriqo()
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && ['coriqo_session', 'coriqo_link', globalThis.CoriqoLinkJob.JOB_KEY].some((k) => k in changes)) renderCoriqo()
})
