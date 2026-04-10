// ScamGuard — Options Page Logic

// Load saved key on page open
document.addEventListener('DOMContentLoaded', () => {
  chrome.storage.sync.get(['geminiApiKey'], (res) => {
    if (res.geminiApiKey) document.getElementById('apiKeyInput').value = res.geminiApiKey;
  });

  document.getElementById('eyeBtn').addEventListener('click', toggleKeyVisibility);
  document.getElementById('testBtn').addEventListener('click', testApiKey);
  document.getElementById('saveBtn').addEventListener('click', saveSettings);
  document.getElementById('removeBtn').addEventListener('click', clearKey);
});

function toggleKeyVisibility() {
  const inp = document.getElementById('apiKeyInput');
  inp.type = inp.type === 'password' ? 'text' : 'password';
}

async function testApiKey() {
  const key = document.getElementById('apiKeyInput').value.trim();
  const box = document.getElementById('keyStatus');
  if (!key) {
    box.className = 'status-box err';
    box.textContent = '✗ Please enter an API key first.';
    return;
  }
  box.className = 'status-box warn';
  box.textContent = 'Testing key with Gemini API...';
  try {
    const resp = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${key}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ parts: [{ text: 'Reply with just the word: OK' }] }],
          generationConfig: { maxOutputTokens: 5 }
        }),
        signal: AbortSignal.timeout(10000)
      }
    );
    if (resp.ok) {
      box.className = 'status-box ok';
      box.textContent = '✓ API key is valid! Gemini AI analysis is enabled.';
    } else {
      const err = await resp.json().catch(() => ({}));
      box.className = 'status-box err';
      box.textContent = `✗ Invalid key — ${err?.error?.message || 'HTTP ' + resp.status}`;
    }
  } catch (e) {
    box.className = 'status-box err';
    box.textContent = `✗ Connection failed: ${e.message}`;
  }
}

function saveSettings() {
  const key = document.getElementById('apiKeyInput').value.trim();
  chrome.storage.sync.set({ geminiApiKey: key }, () => {
    const box = document.getElementById('saveStatus');
    box.className = 'status-box ok';
    box.textContent = key ? '✓ API key saved. Gemini AI is now active.' : '✓ Settings saved (rule engine mode).';
    setTimeout(() => { box.className = 'status-box'; box.style.display = 'none'; }, 3000);
  });
}

function clearKey() {
  document.getElementById('apiKeyInput').value = '';
  chrome.storage.sync.set({ geminiApiKey: '' }, () => {
    const box = document.getElementById('saveStatus');
    box.className = 'status-box ok';
    box.textContent = '✓ API key removed. Using rule engine only.';
    setTimeout(() => { box.className = 'status-box'; box.style.display = 'none'; }, 3000);
  });
}
