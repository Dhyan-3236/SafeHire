# 🛡️ ScamGuard — Chrome Extension

AI-powered Chrome extension to detect fake job/internship emails and scam URLs.
Connects to your local ScamGuard FastAPI server.

---

## 📦 Installation (One-Time Setup)

### Step 1 — Start Your ScamGuard Server
```bash
# In your ScamGuard project folder:
uvicorn app:app --reload
```
Your server should be running at: **http://localhost:8000**

### Step 2 — Load the Extension in Chrome
1. Open Chrome and go to: `chrome://extensions`
2. Toggle **Developer mode ON** (top-right switch)
3. Click **"Load unpacked"**
4. Select this folder: `scamguard-extension/`
5. The 🛡️ ScamGuard icon will appear in your toolbar

### Step 3 — Pin the Extension (Optional)
Click the puzzle icon (🧩) in Chrome toolbar → Pin ScamGuard

---

## 🚀 How to Use

### Manual Analysis
1. Click the 🛡️ ScamGuard icon in Chrome toolbar
2. Paste the suspicious email text in the box
3. Optionally paste the URL from the email
4. Click **"⚡ Analyze Now"**

### Gmail Auto-Extract
When you open an email on **mail.google.com**, ScamGuard automatically fills in the email content. Just click Analyze!

### Right-Click to Check a URL
Right-click any link on any webpage → **"Check this URL for scams"**

### Sample Emails
Use the sample buttons (Scam / Legit / Suspicious / Phishing) to test the extension.

---

## ⚙️ Settings

Click the ⚙ gear icon in the extension popup:
- **Server URL**: Change if your server runs on a different port (default: `http://localhost:8000`)
- **Test Connection**: Verify your server is reachable

---

## 📊 Features

| Feature | Description |
|---|---|
| 🤖 Gemini AI | Full AI-powered analysis when server has API key |
| ⚡ Rule Engine | Works without API key using pattern matching |
| 📧 Gmail Auto-Extract | Detects open emails in Gmail automatically |
| 📋 Scan History | Last 30 scans saved locally |
| 🔗 URL Checking | Domain age, SSL, SPF/DKIM/DMARC checks |
| 🎯 Right-Click | Analyze any selected text or link |
| 🔒 Privacy-First | Your API key never leaves the server |

---

## 🏗️ Project Structure

```
scamguard-extension/
├── manifest.json     ← Extension config
├── popup.html        ← Main UI
├── popup.js          ← UI logic
├── options.html      ← Settings page
├── background.js     ← Service worker (badge, context menu)
├── content.js        ← Gmail auto-detection
├── icons/
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
└── README.md
```

---

## 🔑 Gemini AI Key

The API key is set **server-side only** — the extension never sees it.

**To enable Gemini AI on your server:**
```bash
# Windows
set GEMINI_API_KEY=AIza...

# Mac/Linux
export GEMINI_API_KEY=AIza...

# Then restart:
uvicorn app:app --reload
```

Get a free key at: https://aistudio.google.com/app/apikey

---

## ❓ Troubleshooting

**"Server not reachable"**
→ Make sure `uvicorn app:app --reload` is running
→ Check Settings and confirm the server URL

**Extension not showing in toolbar**
→ Go to `chrome://extensions` → ensure ScamGuard is enabled
→ Click puzzle icon and pin ScamGuard

**Gmail auto-extract not working**
→ Refresh Gmail after installing the extension
→ Make sure you have a specific email open (not the inbox list)

---

*ScamGuard is for awareness only. Always verify independently before sharing personal information.*
