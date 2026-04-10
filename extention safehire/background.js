// ScamGuard — Background Service Worker

// ── CONTEXT MENU SETUP ────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id:       'scamguard-analyze',
    title:    '🛡️ Analyze with ScamGuard',
    contexts: ['selection', 'link', 'page']
  });
  chrome.contextMenus.create({
    id:       'scamguard-analyze-url',
    title:    '🛡️ Check this URL for scams',
    contexts: ['link']
  });
});

// ── CONTEXT MENU CLICK ────────────────────────────────────────
chrome.contextMenus.onClicked.addListener((info, tab) => {
  let payload = {};

  if (info.menuItemId === 'scamguard-analyze' && info.selectionText) {
    payload = { email_text: info.selectionText, url: '' };
  } else if (info.menuItemId === 'scamguard-analyze-url' && info.linkUrl) {
    payload = { email_text: '', url: info.linkUrl };
  } else {
    payload = { email_text: '', url: tab ? tab.url : '' };
  }

  // Save to local storage — popup.js reads this on open
  chrome.storage.local.set({ contextPayload: payload, contextPayloadTs: Date.now() });
});

// ── BADGE HELPERS ─────────────────────────────────────────────
function setBadge(text, color) {
  chrome.action.setBadgeText({ text: text || '' });
  if (color) chrome.action.setBadgeBackgroundColor({ color });
}

// ── MESSAGES FROM POPUP / CONTENT SCRIPTS ────────────────────
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'SCAM_DETECTED') {
    const score = msg.score || 0;
    const color = score >= 60 ? '#ff3d5a' : score >= 30 ? '#ffab00' : '#00e676';
    setBadge(String(score), color);
  }
  if (msg.type === 'CLEAR_BADGE') {
    setBadge('', '#00d4ff');
  }
  return true;
});
