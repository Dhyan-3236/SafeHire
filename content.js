// ScamGuard — Content Script
// Auto-detects open emails in Gmail/Outlook and notifies background

(function() {
  'use strict';

  let lastEmailId = null;

  // Watch for email opens in Gmail
  function watchGmail() {
    const observer = new MutationObserver(() => {
      const emailBody = document.querySelector('.a3s.aiL, .ii.gt .a3s');
      const emailSubject = document.querySelector('h2.hP');

      if (emailBody && emailSubject) {
        const emailId = emailSubject.textContent + emailBody.textContent.slice(0, 50);
        if (emailId !== lastEmailId) {
          lastEmailId = emailId;
          // Inject a subtle "Scan this email" button
          injectScanButton(emailBody, emailSubject);
        }
      }
    });

    observer.observe(document.body, { childList: true, subtree: true });
  }

  // Inject a small "Scan with ScamGuard" button next to email subject
  function injectScanButton(emailBody, emailSubject) {
    // Remove any existing button
    const existing = document.getElementById('scamguard-scan-btn');
    if (existing) existing.remove();

    const btn = document.createElement('button');
    btn.id = 'scamguard-scan-btn';
    btn.innerHTML = '🛡️ Scan';
    btn.title = 'Scan this email with ScamGuard';
    btn.style.cssText = `
      display: inline-flex; align-items: center; gap: 4px;
      margin-left: 12px; padding: 3px 10px;
      background: rgba(0,212,255,0.1); border: 1px solid rgba(0,212,255,0.3);
      border-radius: 4px; color: #00d4ff;
      font-family: 'Space Mono', monospace; font-size: 10px;
      cursor: pointer; letter-spacing: 0.5px;
      vertical-align: middle; transition: all 0.15s;
      position: relative; z-index: 999;
    `;
    btn.onmouseover = () => {
      btn.style.background = 'rgba(0,212,255,0.2)';
    };
    btn.onmouseout = () => {
      btn.style.background = 'rgba(0,212,255,0.1)';
    };
    btn.onclick = (e) => {
      e.stopPropagation();
      openPopupWithEmail(emailBody, emailSubject);
    };

    // Try to insert near the subject
    const subjectContainer = emailSubject.parentElement;
    if (subjectContainer) {
      subjectContainer.style.display = 'flex';
      subjectContainer.style.alignItems = 'center';
      subjectContainer.style.flexWrap = 'wrap';
      subjectContainer.appendChild(btn);
    }
  }

  function openPopupWithEmail(emailBody, emailSubject) {
    // Extract email content
    const gmailFrom = document.querySelector('.gD');
    const from    = gmailFrom ? `From: ${gmailFrom.getAttribute('email') || gmailFrom.textContent.trim()}\n` : '';
    const subject = `Subject: ${emailSubject.textContent.trim()}\n\n`;
    const body    = emailBody.innerText.trim();
    const text    = (from + subject + body).slice(0, 3000);

    // Extract first external URL
    let url = '';
    const links = emailBody.querySelectorAll('a[href]');
    for (const a of links) {
      const href = a.href;
      if (href && !href.includes('google.com') && !href.includes('gstatic') && href.startsWith('http')) {
        url = href;
        break;
      }
    }

    // Store for popup to pick up
    chrome.runtime.sendMessage({
      type: 'STORE_EMAIL',
      text,
      url
    });

    // Open extension popup
    chrome.runtime.sendMessage({ type: 'OPEN_POPUP' });
  }

  // Init
  if (window.location.hostname === 'mail.google.com') {
    watchGmail();
  }

})();
