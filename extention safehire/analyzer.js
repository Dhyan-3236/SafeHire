// ScamGuard — Analysis Engine (Standalone JS Port of analyzer.py)
// No server required. Gemini AI called directly if API key is set.

const RISK_WEIGHTS = {
  fee_request:              30,
  training_fee_model:       28,
  data_harvest:             25,
  body_impersonation:       25,
  impersonation:            25,
  too_good:                 20,
  fake_credential_stack:    20,
  urgency_tactics:          15,
  google_forms_application: 18,
  referral_code:            12,
  anonymous_sender:         20,
  free_email_sender:        12,
  many_links:                8,
};

const TRUST_WEIGHTS = {
  no_fee_statement:    -20,
  offers_stipend:      -18,
  professional_process:-15,
  named_company:       -10,
  real_phone:          -10,
  official_domain:     -25,
};

const SCAM_PATTERNS = {
  fee_request: [
    /registration fee/i, /processing fee/i, /background check fee/i,
    /security deposit/i, /pay.{0,30}confirm/i,
    /advance payment/i, /send money/i, /wire transfer/i,
    /pay.{0,20}join/i, /fee.{0,20}apply/i,
    /rs\.?\s*\d+.{0,20}(fee|deposit|payment)/i,
    /google pay.{0,20}(fee|register|join)/i,
    /paytm.{0,20}(fee|register)/i, /upi.{0,20}(payment|fee)/i,
  ],
  training_fee_model: [
    /training.{0,20}fee/i,
    /fees?.{0,20}(are |will be )?(applicable|charged|required)/i,
    /investment.{0,30}(course|career|program)/i,
    /course.{0,20}fee/i, /enrolment.{0,20}fee/i,
    /nominal.{0,20}fee/i, /training.{0,20}(cost|charge|amount)/i,
    /fees?.{0,10}applicable/i,
  ],
  data_harvest: [
    /send.{0,20}aadhaar/i, /send.{0,20}pan card/i,
    /bank account details/i, /send.{0,20}passport/i,
    /verify.{0,30}account/i, /financial details/i,
    /send.{0,20}id proof/i, /ifsc code/i, /account number/i,
  ],
  urgency_tactics: [
    /expires in \d+ hours?/i, /limited seats?/i, /hurry/i,
    /last chance/i, /immediate joining/i, /act now/i,
    /only \d+ (spots?|seats?|positions?) (left|available|remaining)/i,
    /respond (today|immediately|urgently)/i,
    /\d+ seats? (are )?(remaining|left|available)/i,
    /last day/i, /final (reminder|updation|update|batch)/i,
    /today is the last/i,
  ],
  too_good: [
    /guaranteed job/i, /no experience needed/i, /no qualification required/i,
    /100%\s*(job\s*)?guarantee/i,
    /earn.{0,30}per week.{0,30}no experience/i,
    /rs\.?\s*\d{2,},\d{3}\s*per (week|day)/i,
    /work from home.{0,30}earn/i,
    /part.?time.{0,20}earn.{0,20}(rs|₹)\s*\d+/i,
    /earn.{0,20}(rs|₹)\s*\d{4,}/i,
    /typing job.{0,30}earn/i,
    /placement.{0,20}(upto|up to).{0,10}\d+\s*(lpa|lakh|lac)/i,
    /upto \d+\s*lpa/i,
  ],
  fake_credential_stack: [
    /iit\s+(roorkee|bombay|delhi|madras|kanpur|kharagpur)/i,
    /(nsdc|skill india).{0,80}(iso|nasscom|microsoft|apple|cisco|meta|adobe)/i,
    /co.?brand(ed)?.{0,30}(microsoft|apple|cisco|meta|infosys|tcs|ibm)/i,
    /in alliance with.{0,50}iit/i,
    /proof of work.{0,30}iit/i,
  ],
  google_forms_application: [
    /docs\.google\.com\/forms/i,
    /forms\.gle\//i,
    /bit\.ly\/.{3,20}(form|apply|register|intern)/i,
    /tinyurl\.com\/.{3,20}/i,
  ],
  referral_code: [
    /referral code\s*[:\[]?\s*\w+/i,
    /\[referral.{0,10}code/i,
    /use code\s*[:\[]?\s*\w+.{0,20}(discount|off|apply)/i,
    /promo code\s*[:\[]?\s*\w+/i,
  ],
};

const TRUST_PATTERNS = {
  no_fee_statement: [
    /does not charge/i, /no fees?.{0,30}recruitment/i,
    /we never (ask|charge)/i, /no charges?.{0,30}(selection|hiring|process)/i,
    /no payment.{0,20}(required|asked|needed)/i,
    /completely free/i, /zero cost/i, /at no cost/i,
  ],
  offers_stipend: [
    /stipend.{0,20}(inr|rs|₹|\$)\s*\d+/i,
    /(inr|rs|₹|\$)\s*\d+.{0,20}stipend/i,
    /paid internship/i, /monthly stipend/i,
  ],
  professional_process: [
    /calendar invite/i, /video call via/i, /technical interview/i,
    /hr round/i, /ms teams/i, /zoom meeting/i,
    /confirm your availability/i, /aptitude test/i,
    /background verification/i, /offer letter/i,
  ],
  real_phone: [
    /\+?91[-.\s]?\d{5}[-.\s]?\d{5}/,
    /\b[6-9]\d{9}\b/,
  ],
};

const OFFICIAL_DOMAINS = new Set([
  "google.com","amazon.com","microsoft.com","meta.com","apple.com",
  "infosys.com","tcs.com","wipro.com","accenture.com","ibm.com",
  "linkedin.com","naukri.com","cognizant.com","hcltech.com",
  "capgemini.com","deloitte.com","pwc.com","kpmg.com","ey.com",
  "oracle.com","sap.com","adobe.com","salesforce.com",
  "unstop.com","internshala.com","foundit.in","shine.com",
  "iima.ac.in","iimb.ac.in","iitb.ac.in","iitd.ac.in",
]);

const FREE_EMAIL_PROVIDERS = new Set([
  "gmail.com","yahoo.com","hotmail.com","outlook.com",
  "ymail.com","rediffmail.com","protonmail.com","live.com","aol.com",
]);

const TRUSTED_BRANDS = [
  "amazon","google","microsoft","apple","infosys","tcs","wipro",
  "accenture","ibm","linkedin","naukri","meta","flipkart",
  "hdfc","icici","sbi","paytm","zomato","swiggy","razorpay",
  "deloitte","cognizant","capgemini","pwc","kpmg",
  "oracle","cisco","adobe","barclays","jpmorgan","genpact",
];

const CREDENTIAL_BAIT_NAMES = [
  "iit","iim","nsdc","skill india","nasscom","iso certified",
  "microsoft","apple","cisco","meta","adobe","ibm",
  "tcs","infosys","accenture","deloitte","cognizant",
  "amazon","google","oracle","pwc","kpmg","jpmorgan",
  "barclays","genpact",
];

// ── HELPERS ───────────────────────────────────────────────────

function extractDomain(url) {
  if (!url) return null;
  try {
    if (url.includes('@')) url = url.split('@').slice(-1)[0];
    if (!url.match(/^https?:\/\//)) url = 'https://' + url;
    return new URL(url).hostname.replace(/^www\./, '').toLowerCase();
  } catch {
    const m = url.match(/([a-z0-9-]+\.[a-z]{2,})$/i);
    return m ? m[1].toLowerCase() : url.toLowerCase();
  }
}

function extractLinks(text) {
  return [...(text.match(/https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/g) || [])];
}

function extractSenderDomain(emailText) {
  const m = emailText.match(/From:.*?<?([\w.\-+]+@[\w.\-]+)>?/i);
  if (m) return extractDomain(m[1]);
  const emails = emailText.match(/[\w.\-+]+@[\w.\-]+\.[a-z]{2,}/gi);
  return emails ? extractDomain(emails[0]) : null;
}

function matchPatterns(text, patterns) {
  return patterns.some(p => p.test(text));
}

function countCredentialBait(text) {
  const t = text.toLowerCase();
  return CREDENTIAL_BAIT_NAMES.filter(n => t.includes(n)).length;
}

function detectBodyImpersonation(emailText, senderDomain) {
  const found = [];
  const t = emailText.toLowerCase();
  for (const brand of TRUSTED_BRANDS) {
    const claimPatterns = [
      new RegExp(`greetings from ${brand}`, 'i'),
      new RegExp(`from the (desk|team|hr|office) of ${brand}`, 'i'),
      new RegExp(`this is ${brand}`, 'i'),
      new RegExp(`${brand} (is |are )?(hiring|recruiting|offering)`, 'i'),
      new RegExp(`team ${brand}`, 'i'),
      new RegExp(`on behalf of ${brand}`, 'i'),
    ];
    if (claimPatterns.some(p => p.test(t))) {
      const official = [`${brand}.com`, `${brand}.co.in`, `${brand}.in`, `${brand}.net`];
      if (senderDomain && !official.some(o => senderDomain === o || senderDomain.endsWith('.' + o))) {
        found.push(brand);
      }
    }
  }
  return [...new Set(found)];
}

function detectAnonymousSender(emailText) {
  const t = emailText.toLowerCase();
  const anonPatterns = [
    /regards,?\s*\n?\s*(internship|hr|recruitment|placement|training)\s*(dept|department|team|cell)\.?\s*$/im,
    /regards,?\s*\n?\s*team\.?\s*$/im,
  ];
  if (anonPatterns.some(p => p.test(t))) {
    const hasWebsite = /https?:\/\/(?!forms\.gle|docs\.google\.com|bit\.ly)\S+/i.test(t);
    return !hasWebsite;
  }
  return false;
}

function checkImpersonation(domain) {
  const suspicious = [];
  for (const brand of TRUSTED_BRANDS) {
    if (domain.includes(brand)) {
      const official = [`${brand}.com`, `${brand}.co.in`, `${brand}.in`, `${brand}.net`];
      if (!official.some(o => domain === o || domain.endsWith('.' + o))) {
        suspicious.push(`${brand}.com`);
      }
    }
  }
  return suspicious;
}

// ── GEMINI AI LAYER ───────────────────────────────────────────

const GEMINI_URL = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent';

const GEMINI_PROMPT = `You are ScamGuard, an expert fraud analyst specializing in India's internship, job, and edtech scam ecosystem.

EMAIL / JOB POSTING:
{email_text}
{url_line}

CONTEXT — Common Indian scam patterns:
1. TRAINING-FEE SCAMS: Third-party collects fees for "training" promising MNC/IIT co-branded certificates.
2. BRAND IMPERSONATION: Says "Greetings from INFOSYS" but sent from a training vendor.
3. CREDENTIAL STACKING: 5+ prestigious names (IIT, NSDC, Microsoft, Apple, Cisco) in one email.
4. GOOGLE FORMS APPLICATION: Legitimate companies NEVER use Google Forms for job applications.
5. ANONYMOUS SENDER: Signed as "HR Team" with no verifiable company name.
6. REFERRAL CODES: Scam training networks use referral codes.
7. URGENCY PRESSURE: "2 seats remaining", "Final reminder".
8. LEGITIMATE SIGNALS: Real stipend offered, named company, official email domain, no fee.

Return ONLY valid JSON (no markdown):
{
  "risk_score": <0-100>,
  "risk_level": <"LOW"|"MEDIUM"|"HIGH">,
  "verdict": <"LIKELY SAFE"|"SUSPICIOUS - Verify Independently"|"LIKELY SCAM - Do Not Engage">,
  "explanation": <2-3 sentences>,
  "scam_type": <null|"training_fee_scam"|"brand_impersonation"|"data_phishing"|"fake_job"|"credential_bait"|"anonymous_scam">,
  "flags": [{"severity":"high"|"medium"|"low","text":"<flag>"}],
  "positives": [],
  "checks": {
    "has_fee_request": <bool>,
    "uses_free_email": <bool>,
    "has_urgency_tactics": <bool>,
    "impersonates_brand": <bool>,
    "requests_personal_data": <bool>,
    "professional_process": <bool>,
    "uses_google_forms": <bool>,
    "has_credential_stacking": <bool>,
    "offers_stipend": <bool>,
    "anonymous_sender": <bool>,
    "grammar_quality": <"poor"|"average"|"good">,
    "sender_domain": <string|null>
  }
}`;

async function geminiAnalysis(emailText, url, apiKey) {
  if (!apiKey) return null;
  const prompt = GEMINI_PROMPT
    .replace('{email_text}', (emailText || '').slice(0, 3500))
    .replace('{url_line}', url ? `\nURL/DOMAIN: ${url}` : '');

  try {
    const resp = await fetch(`${GEMINI_URL}?key=${apiKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.1, maxOutputTokens: 1200 },
      }),
      signal: AbortSignal.timeout(30000),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const raw = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    const clean = raw.replace(/```json|```/g, '').trim();
    return JSON.parse(clean);
  } catch (e) {
    console.warn('[Gemini]', e.message);
    return null;
  }
}

// ── MAIN ANALYZE FUNCTION ─────────────────────────────────────

async function analyze(emailText, url, geminiApiKey) {
  let rawScore = 0;
  const flags  = [];
  const tech   = {};

  // Gemini AI layer
  const aiResult = await geminiAnalysis(emailText || '', url, geminiApiKey);
  const aiScore  = aiResult ? (aiResult.risk_score ?? null) : null;

  // Rule-based text analysis
  if (emailText) {
    for (const [key, patterns] of Object.entries(SCAM_PATTERNS)) {
      if (matchPatterns(emailText, patterns)) {
        const w = RISK_WEIGHTS[key] || 10;
        rawScore += w;
        const severity = w >= 20 ? 'high' : 'medium';
        const label = key.replace(/_/g, ' ');
        flags.push({ severity, text: `Pattern: ${label}` });
        tech[`scam_${key}`] = true;
      }
    }

    for (const [key, patterns] of Object.entries(TRUST_PATTERNS)) {
      if (matchPatterns(emailText, patterns)) {
        rawScore += TRUST_WEIGHTS[key] || 0;
        flags.push({ severity: 'low', text: `Trust signal: ${key.replace(/_/g, ' ')}` });
        tech[`trust_${key}`] = true;
      }
    }

    // Sender domain
    const sd = extractSenderDomain(emailText);
    if (sd) {
      tech.sender_domain = sd;
      if (OFFICIAL_DOMAINS.has(sd)) {
        rawScore += TRUST_WEIGHTS.official_domain;
        flags.push({ severity: 'low', text: `Verified official domain: ${sd}` });
      } else if (FREE_EMAIL_PROVIDERS.has(sd)) {
        rawScore += RISK_WEIGHTS.free_email_sender;
        flags.push({ severity: 'medium', text: `Sent from free email (${sd}) — companies use official domains` });
      }
    }

    // Links
    const links = extractLinks(emailText);
    tech.links_found = links.length;
    if (links.length > 5) {
      rawScore += RISK_WEIGHTS.many_links;
      flags.push({ severity: 'medium', text: `${links.length} links found — unusually high for a job email` });
    }

    // Credential stacking
    const credCount = countCredentialBait(emailText);
    tech.credential_bait_count = credCount;
    if (credCount >= 4) {
      rawScore += RISK_WEIGHTS.fake_credential_stack;
      flags.push({ severity: 'high', text: `Credential stacking: ${credCount} prestigious names — real programs don't need this many name-drops` });
    } else if (credCount >= 2) {
      rawScore += Math.floor(RISK_WEIGHTS.fake_credential_stack / 2);
      flags.push({ severity: 'medium', text: `Multiple credential claims (${credCount}) — verify each independently` });
    }

    // Body impersonation
    const bodyImp = detectBodyImpersonation(emailText, sd);
    if (bodyImp.length) {
      rawScore += RISK_WEIGHTS.body_impersonation;
      flags.push({ severity: 'high', text: `Body claims to be from ${bodyImp.map(b=>b.toUpperCase()).join(', ')} but sender domain is unaffiliated — likely impersonation` });
      tech.body_impersonation_targets = bodyImp;
    }

    // Anonymous sender
    if (detectAnonymousSender(emailText)) {
      rawScore += RISK_WEIGHTS.anonymous_sender;
      flags.push({ severity: 'high', text: `Anonymous sender — signed as generic 'HR/Internship Dept' with no verifiable company name` });
      tech.anonymous_sender = true;
    }
  }

  // URL / domain checks (basic client-side only)
  if (url && url.trim()) {
    const domain = extractDomain(url);
    tech.domain = domain;

    if (domain && OFFICIAL_DOMAINS.has(domain)) {
      rawScore += TRUST_WEIGHTS.official_domain;
      flags.push({ severity: 'low', text: `Verified official domain: ${domain}` });
    } else if (domain) {
      // Impersonation check
      const imp = checkImpersonation(domain);
      tech.impersonation_targets = imp;
      if (imp.length) {
        rawScore += RISK_WEIGHTS.impersonation;
        flags.push({ severity: 'high', text: `Domain impersonates: ${imp.join(', ')}` });
      }

      // Known shortener / redirect check
      const shorteners = ['bit.ly','tinyurl.com','t.co','forms.gle','goo.gl','tiny.cc','ow.ly'];
      if (shorteners.some(s => domain.includes(s))) {
        rawScore += 10;
        flags.push({ severity: 'medium', text: `Shortened/redirect URL (${domain}) — actual destination unknown` });
      }
    }
  }

  // Normalise
  rawScore = Math.max(0, rawScore);
  const ruleScore = Math.min(100, Math.round((rawScore / 180) * 100));

  let finalScore;
  if (aiScore !== null) {
    finalScore = Math.round(aiScore * 0.65 + ruleScore * 0.35);
    if (aiResult?.flags?.length) {
      const existing = new Set(flags.map(f => f.text));
      for (const f of aiResult.flags) {
        if (!existing.has(f.text)) flags.push(f);
      }
    }
    if (aiResult?.checks) Object.assign(tech, aiResult.checks);
  } else {
    finalScore = ruleScore;
  }

  finalScore = Math.max(0, Math.min(100, finalScore));

  let riskLevel, verdict;
  if (finalScore < 30)      { riskLevel = 'LOW';    verdict = 'LIKELY SAFE'; }
  else if (finalScore < 60) { riskLevel = 'MEDIUM'; verdict = 'SUSPICIOUS — Verify Independently'; }
  else                      { riskLevel = 'HIGH';   verdict = 'LIKELY SCAM — Do Not Engage'; }

  const explanation = aiResult?.explanation ||
    (finalScore >= 60 ? 'Multiple high-risk signals detected. Do not pay any fees or share personal data.' :
     finalScore >= 30 ? 'Some suspicious patterns detected — verify the company independently before proceeding.' :
                        'Few suspicious signals found. Always verify before sharing personal information.');

  return {
    risk_score:  finalScore,
    trust_score: 100 - finalScore,
    risk_level:  riskLevel,
    verdict,
    explanation,
    scam_type:   aiResult?.scam_type ?? null,
    flags,
    checks:      tech,
    ai_powered:  aiScore !== null,
    positives:   aiResult?.positives ?? [],
  };
}
