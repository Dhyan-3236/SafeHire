// ── CONFIG ─────────────────────────────────────────────────────
let geminiApiKey = '';

// Load saved API key
chrome.storage.sync.get(['geminiApiKey'], (res) => {
  if (res.geminiApiKey) geminiApiKey = res.geminiApiKey;
  updateAiStatus();
  loadContextPayload();
  tryAutoExtract();
});

// ── AI STATUS ──────────────────────────────────────────────────
function updateAiStatus() {
  const dot = document.getElementById('aiDot');
  const txt = document.getElementById('aiStatusText');
  if (geminiApiKey) {
    dot.className = 'ai-dot on';
    txt.innerHTML = '<b>Gemini AI active</b> — full AI-powered analysis enabled';
  } else {
    dot.className = 'ai-dot off';
    txt.innerHTML = '<b>Rule engine only</b> — add Gemini API key in <span class="settings-link" id="statusSettingsLink">Settings</span> for AI analysis';
    // Wire the inline link after it's inserted
    setTimeout(() => {
      const link = document.getElementById('statusSettingsLink');
      if (link) link.addEventListener('click', openOptions);
    }, 0);
  }
}

// ── SAMPLE DATA ────────────────────────────────────────────────
const SAMPLES = {
  scam: {
    text: `From: hr@amazon-jobs-hiring.com\nSubject: URGENT: Job Offer — Immediate Joining Required\n\nDear Candidate,\n\nCongratulations! You have been selected for a work from home data entry position at Amazon.\nSalary: Rs 80,000 per week. No experience needed. Limited seats available.\n\nTo confirm your seat, please pay a registration fee of Rs 2000 via wire transfer.\nAlso send your Aadhaar card, PAN card, and bank account details to confirm joining.\n\nClick here to apply now: http://amazon-jobs-hiring.com/register\n\nHurry — offer expires in 24 hours! Guaranteed job after payment.\n\nRegards,\nAmazon Hiring Team`,
    url: 'amazon-jobs-hiring.com'
  },
  legit: {
    text: `From: careers@tcs.com\nSubject: TCS Interview Invitation — Software Engineer Role\n\nDear Candidate,\n\nThank you for applying to Tata Consultancy Services. We reviewed your profile and would like to invite you for a technical interview for the Software Engineer position.\n\nInterview Details:\n- Date: 15th April 2025\n- Mode: Video call via Microsoft Teams\n- Duration: 1 hour\n\nPlease note: TCS does not charge any fees at any stage of the recruitment process.\n\nFor details: https://www.tcs.com/careers\n\nBest regards,\nPriya Sharma\nTCS Talent Acquisition | +91-22-6778-9999`,
    url: 'tcs.com'
  },
  sus: {
    text: `From: recruiter@infosys-career-portal.net\nSubject: Job Opening at Infosys — Urgent Requirement\n\nHi,\n\nWe found your profile on LinkedIn and think you would be a great fit for a software developer opening at Infosys. Immediate joining is required.\n\nPlease fill out this form: http://infosys-career-portal.net/apply\n\nNote: A small background check processing fee of Rs 500 may be required.\n\nRegards,\nRecruitment Team`,
    url: 'infosys-career-portal.net'
  },
  phishing: {
    text: `From: noreply@linkedin-jobs-verify.com\nSubject: Action Required: Verify your LinkedIn Job Application\n\nDear User,\n\nYour job application requires immediate verification. Multiple companies have shortlisted your profile.\n\nVerify your account: https://linkedin-jobs-verify.com/verify?token=abc123\n\nYou must verify within 48 hours or your applications will be cancelled.\n\nPlease send: Full name, date of birth, bank details for salary processing.\n\nLinkedIn Recruitment Services`,
    url: 'linkedin-jobs-verify.com'
  }
};

function loadSample(type) {
  document.getElementById('emailText').value = SAMPLES[type].text;
  document.getElementById('urlInput').value  = SAMPLES[type].url;
  hideResults();
}

function clearAll() {
  document.getElementById('emailText').value = '';
  document.getElementById('urlInput').value  = '';
  document.getElementById('extractBadge').classList.remove('show');
  hideResults();
}

function hideResults() {
  document.getElementById('results').style.display   = 'none';
  document.getElementById('loader').style.display    = 'none';
  document.getElementById('errorBox').style.display  = 'none';
  document.getElementById('errorBox').textContent    = '';
}

// ── TAB SWITCHING ──────────────────────────────────────────────
function switchTab(tab) {
  document.getElementById('tabAnalyze').classList.toggle('active', tab === 'analyze');
  document.getElementById('tabHistory').classList.toggle('active', tab === 'history');
  document.getElementById('panelAnalyze').style.display = tab === 'analyze' ? '' : 'none';
  document.getElementById('panelHistory').style.display = tab === 'history' ? '' : 'none';
  if (tab === 'history') renderHistory();
}

// ── SETTINGS ──────────────────────────────────────────────────
function openOptions() {
  chrome.runtime.openOptionsPage();
}

// ── CONTEXT MENU PAYLOAD ───────────────────────────────────────
function loadContextPayload() {
  chrome.storage.local.get(['contextPayload', 'contextPayloadTs'], (res) => {
    if (!res.contextPayload || !res.contextPayloadTs) return;
    if (Date.now() - res.contextPayloadTs > 5000) return;
    const p = res.contextPayload;
    if (p.email_text) document.getElementById('emailText').value = p.email_text;
    if (p.url)        document.getElementById('urlInput').value  = p.url;
    chrome.storage.local.remove(['contextPayload', 'contextPayloadTs']);
    if (p.url || p.email_text) {
      document.getElementById('extractMsg').textContent = 'Content loaded from right-click';
      document.getElementById('extractBadge').classList.add('show');
    }
  });
}

// ── AUTO-EXTRACT FROM GMAIL ────────────────────────────────────
async function tryAutoExtract() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) return;
    const isMailPage = (
      tab.url.includes('mail.google.com') ||
      tab.url.includes('outlook.live.com') ||
      tab.url.includes('outlook.office.com') ||
      tab.url.includes('mail.yahoo.com')
    );
    if (!isMailPage) return;

    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractEmailFromPage
    });

    if (results && results[0] && results[0].result) {
      const extracted = results[0].result;
      if (extracted.text && extracted.text.length > 30) {
        document.getElementById('emailText').value = extracted.text;
        if (extracted.url) document.getElementById('urlInput').value = extracted.url;
        let source = 'email';
        if (tab.url.includes('mail.google.com')) source = 'Gmail';
        if (tab.url.includes('outlook'))         source = 'Outlook';
        if (tab.url.includes('mail.yahoo.com'))  source = 'Yahoo Mail';
        document.getElementById('extractMsg').textContent = `Email auto-extracted from ${source}`;
        document.getElementById('extractBadge').classList.add('show');
      }
    }
  } catch (e) { /* silent fail */ }
}

function extractEmailFromPage() {
  let text = '', url = '';
  try {
    const gmailBody = document.querySelector('.a3s.aiL, .ii.gt .a3s');
    const gmailSubj = document.querySelector('h2.hP');
    const gmailFrom = document.querySelector('.gD');
    if (gmailBody) {
      const from    = gmailFrom ? `From: ${gmailFrom.getAttribute('email') || gmailFrom.textContent.trim()}\n` : '';
      const subject = gmailSubj ? `Subject: ${gmailSubj.textContent.trim()}\n\n` : '';
      text = from + subject + gmailBody.innerText.trim();
      const links = gmailBody.querySelectorAll('a[href]');
      for (const a of links) {
        const href = a.href;
        if (href && !href.includes('google.com') && !href.includes('gstatic') && href.startsWith('http')) {
          url = href; break;
        }
      }
    }
    if (!text) {
      const outBody = document.querySelector('.ReadMsgBody, [role="main"] .allowTextSelection');
      const outSubj = document.querySelector('.subject');
      if (outBody) {
        const subj = outSubj ? `Subject: ${outSubj.textContent.trim()}\n\n` : '';
        text = subj + outBody.innerText.trim();
      }
    }
  } catch(e) {}
  return { text: text.slice(0, 3000), url };
}

// ── PROGRESS ANIMATION ─────────────────────────────────────────
let stepTimer = null;
function startProgress() {
  ['s1','s2','s3','s4','s5'].forEach(s => { document.getElementById(s).className = 'step'; });
  document.getElementById('progressFill').style.width = '0%';
  let i = 0;
  stepTimer = setInterval(() => {
    if (i > 0) document.getElementById('s'+i).className = 'step done';
    if (i < 5) {
      document.getElementById('s'+(i+1)).className = 'step active';
      document.getElementById('progressFill').style.width = ((i+1)/5*90)+'%';
      i++;
    }
  }, 700);
}
function stopProgress() {
  clearInterval(stepTimer);
  ['s1','s2','s3','s4','s5'].forEach(s => document.getElementById(s).className = 'step done');
  document.getElementById('progressFill').style.width = '100%';
}

// ── MAIN ANALYSIS — fully local, no server ─────────────────────
async function runAnalysis() {
  const emailText = document.getElementById('emailText').value.trim();
  const url       = document.getElementById('urlInput').value.trim();

  if (!emailText && !url) {
    showError('Please paste an email or enter a URL to analyze.');
    return;
  }

  const btn = document.getElementById('analyzeBtn');
  btn.disabled = true;
  document.getElementById('results').style.display  = 'none';
  document.getElementById('errorBox').style.display = 'none';
  document.getElementById('loader').style.display   = 'block';
  startProgress();

  try {
    const data = await analyze(emailText || null, url || null, geminiApiKey || null);
    stopProgress();
    await new Promise(r => setTimeout(r, 300));
    renderResults(data);
    saveToHistory(data, emailText, url);
    // Update badge
    chrome.runtime.sendMessage({ type: 'SCAM_DETECTED', score: String(data.risk_score) });
  } catch (err) {
    stopProgress();
    showError(`Analysis error: ${err.message}`);
  } finally {
    document.getElementById('loader').style.display = 'none';
    btn.disabled = false;
  }
}

// ── RENDER RESULTS ─────────────────────────────────────────────
function renderResults(data) {
  const score    = data.risk_score  ?? 0;
  const level    = data.risk_level  ?? 'LOW';
  const flags    = data.flags       ?? [];
  const checks   = data.checks      ?? {};
  const powered  = data.ai_powered  ?? false;
  const positives = data.positives  ?? [];

  const color = level==='HIGH' ? 'var(--high)' : level==='MEDIUM' ? 'var(--med)' : 'var(--low)';
  const cls   = level==='HIGH' ? 'c-high' : level==='MEDIUM' ? 'c-med' : 'c-low';

  const arc = document.getElementById('ringArc');
  arc.style.stroke = color;
  setTimeout(() => { arc.style.strokeDashoffset = 251.33 - (score/100)*251.33; }, 100);

  document.getElementById('scoreNum').textContent   = score;
  document.getElementById('scoreNum').className     = `ring-num ${cls}`;
  document.getElementById('riskLabel').textContent  = level + ' RISK';
  document.getElementById('riskLabel').className    = `verdict-level ${cls}`;
  document.getElementById('verdictMain').textContent = data.verdict ?? level;
  document.getElementById('verdictMain').className  = `verdict-main ${cls}`;
  document.getElementById('verdictDetail').textContent = '';

  document.getElementById('aiExplText').textContent = data.explanation ?? '';
  const explLabel = document.getElementById('aiExplLabel');
  if (powered) {
    explLabel.textContent = '✦ Gemini AI Assessment';
    document.getElementById('aiExplBox').style.borderLeftColor = 'var(--accent)';
  } else {
    explLabel.textContent = '⚡ Rule Engine Analysis';
    document.getElementById('aiExplBox').style.borderLeftColor = 'var(--med)';
  }

  const flagsEl  = document.getElementById('flagsList');
  const allFlags = [...flags];
  positives.forEach(p => allFlags.push({ severity: 'low', text: '✓ ' + p }));

  if (!allFlags.length) {
    flagsEl.innerHTML = '<div class="no-flags">✓ No suspicious signals detected.</div>';
  } else {
    flagsEl.innerHTML = allFlags.slice(0, 8).map((f, i) => {
      const fcls = f.severity==='high' ? 'flag-high' : f.severity==='medium' ? 'flag-med' : f.severity==='low' ? 'flag-low' : 'flag-neutral';
      const icls = f.severity==='high' ? 'c-high' : f.severity==='medium' ? 'c-med' : 'c-low';
      const icon = f.severity==='high' ? '!' : f.severity==='medium' ? '?' : '✓';
      return `<div class="flag ${fcls}" style="animation-delay:${i*0.04}s">
        <div class="flag-icon ${icls}">${icon}</div>
        <span>${f.text}</span>
      </div>`;
    }).join('') + (allFlags.length > 8 ? `<div style="font-family:var(--mono);font-size:9px;color:var(--muted);padding:4px 10px">+${allFlags.length-8} more signals</div>` : '');
  }

  const cells = [];
  const addBool = (val, name, invert=false) => {
    if (val===undefined||val===null) return;
    const bad = invert ? !val : val;
    cells.push({ name, val: val ? 'YES' : 'NO', cls: bad ? 'c-high' : 'c-low' });
  };
  const addInfo = (val, name, cls='c-acc') => {
    if (!val && val!==0) return;
    cells.push({ name, val: String(val), cls });
  };

  addBool(checks.has_fee_request,        'Fee Request');
  addBool(checks.uses_free_email,        'Free Email');
  addBool(checks.has_urgency_tactics,    'Urgency');
  addBool(checks.impersonates_brand,     'Brand Spoof');
  addBool(checks.requests_personal_data, 'Data Harvest');
  addBool(checks.professional_process,   'Pro Process', true);
  if (checks.grammar_quality) {
    const gcls = checks.grammar_quality==='poor' ? 'c-high' : checks.grammar_quality==='average' ? 'c-med' : 'c-low';
    cells.push({ name:'Grammar', val: checks.grammar_quality.toUpperCase(), cls: gcls });
  }
  addInfo(checks.domain || checks.sender_domain, 'Domain', 'c-acc');
  cells.push({ name:'Risk Score', val: score+'/100', cls });
  cells.push({ name:'Engine', val: powered ? 'GEMINI' : 'RULES', cls: powered ? 'c-acc':'c-mut' });

  document.getElementById('checksGrid').innerHTML = cells.slice(0, 12).map(c => `
    <div class="check-cell">
      <div class="check-name">${c.name}</div>
      <div class="check-val ${c.cls}">${c.val}</div>
    </div>`).join('');

  document.getElementById('results').style.display = 'block';
}

// ── ERROR ──────────────────────────────────────────────────────
function showError(msg) {
  const el = document.getElementById('errorBox');
  el.textContent = '⚠ ' + msg;
  el.style.display = 'block';
}

// ── HISTORY ───────────────────────────────────────────────────
function saveToHistory(data, emailText, url) {
  chrome.storage.local.get(['history'], (res) => {
    const history = res.history || [];
    history.unshift({
      ts: Date.now(), score: data.risk_score,
      level: data.risk_level, verdict: data.verdict,
      snippet: (emailText || url || '').slice(0, 100), url
    });
    chrome.storage.local.set({ history: history.slice(0, 30) });
  });
}

function renderHistory() {
  const el = document.getElementById('historyContent');
  chrome.storage.local.get(['history'], (res) => {
    const history = res.history || [];
    if (!history.length) {
      el.innerHTML = '<div class="history-empty">No scans yet.<br>Analyze an email to see history here.</div>';
      return;
    }
    const cls = (level) => level==='HIGH' ? 'c-high' : level==='MEDIUM' ? 'c-med' : 'c-low';
    el.innerHTML = history.map(h => {
      const d = new Date(h.ts);
      const timeStr = d.toLocaleDateString('en-IN',{day:'numeric',month:'short'}) + ' ' +
                      d.toLocaleTimeString('en-IN',{hour:'2-digit',minute:'2-digit'});
      return `<div class="history-item">
        <div class="hist-top">
          <span class="hist-score ${cls(h.level)}">${h.score}/100</span>
          <span class="hist-time">${timeStr}</span>
        </div>
        <div class="hist-verdict ${cls(h.level)}">${h.verdict || h.level}</div>
        <div class="hist-snippet">${escHtml(h.snippet)}</div>
      </div>`;
    }).join('') + `<button class="hist-clear-btn" onclick="clearHistory()">Clear History</button>`;
  });
}

function clearHistory() {
  chrome.storage.local.set({ history: [] }, () => renderHistory());
}

function escHtml(s) {
  return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── WIRE UP ALL BUTTON EVENTS ──────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('settingsBtn').addEventListener('click', openOptions);
  document.getElementById('tabAnalyze').addEventListener('click', () => switchTab('analyze'));
  document.getElementById('tabHistory').addEventListener('click', () => switchTab('history'));
  document.getElementById('analyzeBtn').addEventListener('click', runAnalysis);
  document.getElementById('clearBtn').addEventListener('click', clearAll);
  document.getElementById('sampleScam').addEventListener('click', () => loadSample('scam'));
  document.getElementById('sampleLegit').addEventListener('click', () => loadSample('legit'));
  document.getElementById('sampleSus').addEventListener('click', () => loadSample('sus'));
  document.getElementById('samplePhishing').addEventListener('click', () => loadSample('phishing'));
});
