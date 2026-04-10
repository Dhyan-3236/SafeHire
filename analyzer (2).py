"""
ScamGuard — Core Analysis Engine v3.0
--------------------------------------
AI Layer: Google Gemini (gemini-1.5-flash) — FREE tier
Get your free key: https://aistudio.google.com/app/apikey

HOW TO SET YOUR KEY:
  Windows:   set GEMINI_API_KEY=AIza...
  Mac/Linux: export GEMINI_API_KEY=AIza...

WHAT'S NEW IN v3.0:
  1. Google Forms / short-link detection (huge Indian scam signal)
  2. Body-text brand impersonation ("Greetings from INFOSYS" but sender is not)
  3. Fake credential stacking (IIT + NSDC + 5 MNCs for a 2-month course)
  4. Anonymous sender / missing company identity detection
  5. Training-fee scam model ("Fees are applicable", "investment in courses")
  6. Redirect / tracking URL resolution (awstrack.me, moengage, etc.)
  7. Referral code pattern (used by training scam networks)
  8. Stipend as trust signal (real internships pay you, not the other way)
  9. Much richer Gemini prompt tuned for Indian edtech/internship scams
 10. Weighted blend re-tuned; score never negative
"""

import os, re, json, ssl, socket, datetime
import requests as req_lib
import dns.resolver
import whois
import tldextract

# ─────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────

RISK_WEIGHTS = {
    "fee_request":              30,
    "training_fee_model":       28,   # NEW — "fees applicable", "investment in course"
    "data_harvest":             25,
    "body_impersonation":       25,   # NEW — claims to be MNC in body but isn't
    "impersonation":            25,
    "too_good":                 20,
    "fake_credential_stack":    20,   # NEW — IIT + NSDC + 5 MNCs for 2-month course
    "urgency_tactics":          15,
    "google_forms_application": 18,   # NEW — Google Forms for job/internship application
    "referral_code":            12,   # NEW — referral codes used by scam training networks
    "anonymous_sender":         20,   # NEW — no company name, just "HR Dept" or "Team"
    "no_ssl":                   15,
    "young_domain":             15,
    "free_email_sender":        12,
    "no_dmarc":                  8,
    "no_spf":                    7,
    "no_dkim":                   7,
    "no_website":               10,
    "many_links":                8,
    "domain_age_unknown":        8,
    "tracking_redirect":         5,   # NEW — link goes through redirect/tracker
}

TRUST_WEIGHTS = {
    "official_domain":      -25,
    "no_fee_statement":     -20,
    "offers_stipend":       -18,   # NEW — real internships pay stipend
    "professional_process": -15,
    "named_company":        -10,   # NEW — clear company identity with verifiable name
    "real_phone":           -10,
    "tls_valid":             -5,
}

SCAM_PATTERNS = {
    "fee_request": [
        r"registration fee", r"processing fee", r"background check fee",
        r"security deposit", r"pay.{0,30}confirm",
        r"advance payment", r"send money", r"wire transfer",
        r"pay.{0,20}join", r"fee.{0,20}apply",
        r"rs\.?\s*\d+.{0,20}(fee|deposit|payment)",
        r"google pay.{0,20}(fee|register|join)",
        r"paytm.{0,20}(fee|register)", r"upi.{0,20}(payment|fee)",
    ],
    "training_fee_model": [   # NEW
        r"training.{0,20}fee",
        r"fees?.{0,20}(are |will be )?(applicable|charged|required)",
        r"investment.{0,30}(course|career|program)",
        r"course.{0,20}fee",
        r"enrolment.{0,20}fee",
        r"nominal.{0,20}fee",
        r"training.{0,20}(cost|charge|amount)",
        r"fees?.{0,10}applicable",
    ],
    "data_harvest": [
        r"send.{0,20}aadhaar", r"send.{0,20}pan card",
        r"bank account details", r"send.{0,20}passport",
        r"verify.{0,30}account", r"financial details",
        r"send.{0,20}id proof", r"ifsc code", r"account number",
    ],
    "urgency_tactics": [
        r"expires in \d+ hours?", r"limited seats?", r"hurry",
        r"last chance", r"immediate joining", r"act now",
        r"only \d+ (spots?|seats?|positions?) (left|available|remaining)",
        r"respond (today|immediately|urgently)",
        r"\d+ seats? (are )?(remaining|left|available)",
        r"last day", r"final (reminder|updation|update|batch)",
        r"today is the last",
    ],
    "too_good": [
        r"guaranteed job", r"no experience needed", r"no qualification required",
        r"100%\s*(job\s*)?guarantee",
        r"earn.{0,30}per week.{0,30}no experience",
        r"rs\.?\s*\d{2,},\d{3}\s*per (week|day)", r"work from home.{0,30}earn",
        r"part.?time.{0,20}earn.{0,20}(rs|₹)\s*\d+",
        r"earn.{0,20}(rs|₹)\s*\d{4,}", r"typing job.{0,30}earn",
        r"placement.{0,20}(upto|up to).{0,10}\d+\s*(lpa|lakh|lac)",
        r"upto \d+\s*lpa",
    ],
    "fake_credential_stack": [   # NEW — stacking 3+ unrelated prestigious names
        # Detected programmatically below, these are helper anchors
        r"iit\s+(roorkee|bombay|delhi|madras|kanpur|kharagpur)",
        r"(nsdc|skill india).{0,80}(iso|nasscom|microsoft|apple|cisco|meta|adobe)",
        r"co.?brand(ed)?.{0,30}(microsoft|apple|cisco|meta|infosys|tcs|ibm)",
        r"in alliance with.{0,50}iit",
        r"proof of work.{0,30}iit",
    ],
    "google_forms_application": [   # NEW
        r"docs\.google\.com/forms",
        r"forms\.gle/",
        r"bit\.ly/.{3,20}(form|apply|register|intern)",
        r"tinyurl\.com/.{3,20}",
    ],
    "referral_code": [   # NEW
        r"referral code\s*[:\[]?\s*\w+",
        r"\[referral.{0,10}code",
        r"use code\s*[:\[]?\s*\w+.{0,20}(discount|off|apply)",
        r"promo code\s*[:\[]?\s*\w+",
    ],
}

TRUST_PATTERNS = {
    "no_fee_statement": [
        r"does not charge", r"no fees?.{0,30}recruitment",
        r"we never (ask|charge)", r"no charges?.{0,30}(selection|hiring|process)",
        r"no payment.{0,20}(required|asked|needed)",
        r"completely free", r"zero cost", r"at no cost",
    ],
    "offers_stipend": [   # NEW — real internships pay, not the other way
        r"stipend.{0,20}(inr|rs|₹|\$)\s*\d+",
        r"(inr|rs|₹|\$)\s*\d+.{0,20}stipend",
        r"paid internship",
        r"monthly stipend",
    ],
    "professional_process": [
        r"calendar invite", r"video call via", r"technical interview",
        r"hr round", r"ms teams", r"zoom meeting",
        r"confirm your availability", r"aptitude test",
        r"background verification", r"offer letter",
    ],
    "real_phone": [
        r"\+?91[-.\s]?\d{5}[-.\s]?\d{5}",
        r"\b[6-9]\d{9}\b",
    ],
}

OFFICIAL_DOMAINS = {
    "google.com", "amazon.com", "microsoft.com", "meta.com", "apple.com",
    "infosys.com", "tcs.com", "wipro.com", "accenture.com", "ibm.com",
    "linkedin.com", "naukri.com", "cognizant.com", "hcltech.com",
    "capgemini.com", "deloitte.com", "pwc.com", "kpmg.com", "ey.com",
    "oracle.com", "sap.com", "adobe.com", "salesforce.com",
    "unstop.com", "internshala.com", "foundit.in", "shine.com",
    "iima.ac.in", "iimb.ac.in", "iitb.ac.in", "iitd.ac.in",
    "iimahd.ernet.in",
}

# Domains of legitimate email marketing / tracking platforms
# Emails routed through these are NOT inherently suspicious
LEGITIMATE_TRACKING_DOMAINS = {
    "awstrack.me",           # Amazon SES tracking
    "moengage.com",          # MoEngage marketing platform
    "sendgrid.net",
    "mailchimp.com",
    "constantcontact.com",
    "hubspot.com",
    "klaviyo.com",
    "mailgun.org",
    "sparkpostmail.com",
    "amazonses.com",
    "salesforce.com",
    "marketo.com",
    "braze.com",
    "iterable.com",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "ymail.com", "rediffmail.com", "protonmail.com", "live.com", "aol.com",
}

TRUSTED_BRANDS = [
    "amazon", "google", "microsoft", "apple", "infosys", "tcs", "wipro",
    "accenture", "ibm", "linkedin", "naukri", "meta", "flipkart",
    "hdfc", "icici", "sbi", "paytm", "zomato", "swiggy", "razorpay",
    "deloitte", "cognizant", "capgemini", "pwc", "kpmg",
    "oracle", "cisco", "adobe", "barclays", "jpmorgan", "genpact",
]

# Prestigious names used to fabricate credibility in training scams
CREDENTIAL_BAIT_NAMES = [
    "iit", "iim", "nsdc", "skill india", "nasscom", "iso certified",
    "microsoft", "apple", "cisco", "meta", "adobe", "ibm",
    "tcs", "infosys", "accenture", "deloitte", "cognizant",
    "amazon", "google", "oracle", "pwc", "kpmg", "jpmorgan",
    "barclays", "genpact",
]


# ─────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────

def extract_domain(url: str) -> str:
    if "@" in url:
        url = url.split("@")[-1]
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return url.strip().lower()
    return f"{ext.domain}.{ext.suffix}".lower()


def extract_links(text: str) -> list:
    return re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', text)


def extract_sender_domain(email_text: str):
    m = re.search(r'From:.*?<?([\w.\-+]+@[\w.\-]+)>?', email_text, re.IGNORECASE)
    if m:
        return extract_domain(m.group(1))
    emails = re.findall(r'[\w.\-+]+@[\w.\-]+\.[a-z]{2,}', email_text, re.IGNORECASE)
    return extract_domain(emails[0]) if emails else None


def match_patterns(text: str, patterns: list) -> list:
    t = text.lower()
    return [p for p in patterns if re.search(p, t)]


def resolve_redirect_url(url: str, timeout: int = 6) -> str:
    """Follow redirects and return the final URL. Returns original on failure."""
    try:
        r = req_lib.head(
            url, timeout=timeout, allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        return r.url
    except Exception:
        try:
            r = req_lib.get(
                url, timeout=timeout, allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0"},
                stream=True,
            )
            return r.url
        except Exception:
            return url


def is_tracking_redirect(url: str) -> tuple[bool, str | None]:
    """
    Returns (is_redirect, resolved_domain).
    Checks if the URL is a known tracker/redirect and resolves to the real domain.
    """
    domain = extract_domain(url)
    known_trackers = {
        "awstrack.me", "moengage.com", "api-03.moengage.com",
        "bit.ly", "tinyurl.com", "t.co", "ow.ly", "rebrand.ly",
        "forms.gle", "goo.gl", "tiny.cc", "is.gd",
    }
    is_redirect = any(t in domain for t in known_trackers)
    resolved_domain = None
    if is_redirect:
        try:
            final_url = resolve_redirect_url(url)
            resolved_domain = extract_domain(final_url)
        except Exception:
            pass
    return is_redirect, resolved_domain


def count_credential_bait(text: str) -> int:
    """Count how many prestigious names are mentioned in the email body."""
    t = text.lower()
    return sum(1 for name in CREDENTIAL_BAIT_NAMES if name in t)


def detect_body_impersonation(email_text: str, sender_domain: str | None) -> list:
    """
    Detects when email BODY claims to be from a major brand
    but the sender domain does not belong to that brand.
    E.g. body says 'Greetings from INFOSYS' but sender is krutanic.com
    """
    found = []
    t = email_text.lower()
    for brand in TRUSTED_BRANDS:
        # Phrases that claim to BE the brand (not just partner with it)
        claim_patterns = [
            rf"greetings from {brand}",
            rf"from the (desk|team|hr|office) of {brand}",
            rf"this is {brand}",
            rf"{brand} (is |are )?(hiring|recruiting|offering)",
            rf"team {brand}",
            rf"on behalf of {brand}[^,\.\n]{{0,10}}$",
        ]
        for pat in claim_patterns:
            if re.search(pat, t):
                # Check if sender domain actually belongs to this brand
                official = [f"{brand}.com", f"{brand}.co.in", f"{brand}.in",
                            f"{brand}.net", f"{brand}.org"]
                if sender_domain and not any(
                    sender_domain == v or sender_domain.endswith("." + v)
                    for v in official
                ):
                    found.append(brand)
                    break
    return list(set(found))


def detect_anonymous_sender(email_text: str) -> bool:
    """
    Returns True if the email has no identifiable company and
    signs off as a generic department (HR Dept, Internship Team, etc.)
    """
    t = email_text.lower()
    # Signature patterns with no company name
    anon_signatures = [
        r"regards,?\s*\n?\s*(internship|hr|recruitment|placement|training)\s*(dept|department|team|cell)\.?\s*$",
        r"regards,?\s*\n?\s*team\.?\s*$",
        r"^(regards|thanks),?\s*\n?\s*[^a-z\n]{0,5}\s*$",
    ]
    # If any anon signature found
    for pat in anon_signatures:
        if re.search(pat, t, re.MULTILINE | re.IGNORECASE):
            # And no verifiable company website or official domain in email
            has_website = bool(re.search(r'https?://(?!forms\.gle|docs\.google\.com|bit\.ly)\S+', t))
            if not has_website:
                return True
    return False


# ─────────────────────────────────────────────────────────
# DOMAIN CHECKS
# ─────────────────────────────────────────────────────────

def check_spf(domain):
    try:
        records = dns.resolver.resolve(domain, "TXT", lifetime=6)
        return any("v=spf1" in str(r).lower() for r in records)
    except Exception:
        return False


def check_dkim(domain):
    for sel in ["default","google","selector1","selector2","mail","smtp","email","k1"]:
        try:
            dns.resolver.resolve(f"{sel}._domainkey.{domain}", "TXT", lifetime=4)
            return True
        except Exception:
            pass
    return False


def check_dmarc(domain):
    try:
        records = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=6)
        return any("v=dmarc1" in str(r).lower() for r in records)
    except Exception:
        return False


def check_domain_age(domain):
    try:
        info = whois.whois(domain)
        creation = info.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if not isinstance(creation, datetime.datetime):
            return None
        if hasattr(creation, "tzinfo") and creation.tzinfo:
            creation = creation.replace(tzinfo=None)
        return (datetime.datetime.utcnow() - creation).days
    except Exception:
        return None


def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return True, issuer.get("organizationName", "Unknown")
    except Exception:
        return False, None


def check_website(url):
    if not url.startswith("http"):
        url = f"https://{url}"
    try:
        r = req_lib.get(url, timeout=6, allow_redirects=True,
                        headers={"User-Agent": "Mozilla/5.0"})
        return r.status_code == 200
    except Exception:
        return False


def check_impersonation(domain: str) -> list:
    suspicious = []
    for brand in TRUSTED_BRANDS:
        if brand in domain:
            official = [f"{brand}.com", f"{brand}.co.in", f"{brand}.in",
                        f"{brand}.net", f"{brand}.org"]
            if not any(domain == v or domain.endswith("." + v) for v in official):
                suspicious.append(f"{brand}.com")
    return suspicious


# ─────────────────────────────────────────────────────────
# GEMINI AI LAYER
# ─────────────────────────────────────────────────────────

_GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"

_PROMPT = """You are ScamGuard, an expert fraud analyst specializing in India's internship, job, and edtech scam ecosystem.

EMAIL / JOB POSTING:
{email_text}
{url_line}

CONTEXT — Common Indian scam patterns to watch for:
1. TRAINING-FEE SCAMS: A third-party company (not the actual MNC) collects fees for "training" and promises certificates co-branded with MNCs or IITs. The MNC has no involvement.
2. BRAND IMPERSONATION: Email says "Greetings from INFOSYS" but is actually from a small training vendor. The brand is mentioned to build false trust, not because the company is hiring.
3. CREDENTIAL STACKING: Listing 5+ prestigious names (IIT, NSDC, Skill India, Microsoft, Apple, Cisco, Meta in ONE email) is a red flag — real programs don't need to inflate credentials this way.
4. GOOGLE FORMS APPLICATION: Legitimate companies (Infosys, TCS, Amazon) NEVER use Google Forms or bit.ly for job applications. This is an almost certain scam signal.
5. ANONYMOUS SENDER: Signed as "Internship Dept" or "HR Team" with no verifiable company name is highly suspicious.
6. REFERRAL CODES: Scam training networks use referral codes to track recruiters who get a cut of the fee.
7. URGENCY + PRESSURE: "2 seats remaining", "Final reminder", "You haven't responded" — classic pressure tactics.
8. LEGITIMATE SIGNALS: Real stipend offered (company pays you), named company with verifiable domain, official email domain, offer letter process, no fee of any kind.

Analyze ALL signals above. Be especially sensitive to the difference between:
- A company HIRING (legitimate)
- A training vendor USING a company's name to sell paid courses (scam)

Return ONLY valid JSON (no markdown, no code blocks):
{{
  "risk_score": <integer 0-100>,
  "risk_level": <"LOW"|"MEDIUM"|"HIGH">,
  "verdict": <"LIKELY SAFE"|"SUSPICIOUS - Verify Independently"|"LIKELY SCAM - Do Not Engage">,
  "one_line_verdict": <one sharp sentence for an Indian job seeker>,
  "explanation": <2-3 sentences of clear reasoning>,
  "scam_type": <null or one of: "training_fee_scam"|"brand_impersonation"|"data_phishing"|"fake_job"|"credential_bait"|"anonymous_scam">,
  "flags": [{{"severity":"high"|"medium"|"low","text":"<specific flag>"}}],
  "positives": [<trust signals found, empty array if none>],
  "checks": {{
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
    "sender_domain": <domain string or null>
  }}
}}"""


def gemini_analysis(email_text: str, url: str = None, api_key: str = None) -> dict | None:
    key = api_key or os.environ.get("GEMINI_API_KEY")
    if not key:
        return None

    prompt = _PROMPT.format(
        email_text=email_text[:3500],
        url_line=f"\nURL/DOMAIN: {url}" if url else "",
    )

    try:
        resp = req_lib.post(
            f"{_GEMINI_URL}?key={key}",
            headers={"Content-Type": "application/json"},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": 0.1,
                    "maxOutputTokens": 1200,
                    "responseMimeType": "application/json",
                },
            },
            timeout=25,
        )
        resp.raise_for_status()
        raw = (resp.json()
                   .get("candidates", [{}])[0]
                   .get("content", {})
                   .get("parts", [{}])[0]
                   .get("text", ""))
        clean = re.sub(r"```json|```", "", raw).strip()
        return json.loads(clean)

    except json.JSONDecodeError:
        print("[Gemini] Could not parse JSON from response")
        return None
    except req_lib.exceptions.HTTPError:
        print(f"[Gemini] HTTP error {resp.status_code}: {resp.text[:200]}")
        return None
    except Exception as e:
        print(f"[Gemini] {type(e).__name__}: {e}")
        return None


# ─────────────────────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────

def analyze(
    email_text: str = None,
    url: str = None,
    gemini_api_key: str = None,
) -> dict:
    raw_score = 0
    flags     = []
    tech      = {}

    # Layer 3: Gemini AI (optional)
    ai_result = gemini_analysis(email_text or "", url, gemini_api_key)
    ai_score  = ai_result.get("risk_score") if ai_result else None

    # Layer 1: Rule-based text analysis
    if email_text:
        for key, patterns in SCAM_PATTERNS.items():
            if match_patterns(email_text, patterns):
                w = RISK_WEIGHTS[key]
                raw_score += w
                severity = "high" if w >= 20 else "medium"
                label = key.replace("_", " ")
                flags.append({"severity": severity, "text": f"Scam pattern: {label}"})
                tech[f"scam_{key}"] = True

        for key, patterns in TRUST_PATTERNS.items():
            if match_patterns(email_text, patterns):
                raw_score += TRUST_WEIGHTS.get(key, 0)
                flags.append({"severity": "low",
                               "text": f"Trust signal: {key.replace('_', ' ')}"})
                tech[f"trust_{key}"] = True

        # Sender domain
        sd = extract_sender_domain(email_text)
        if sd:
            tech["sender_domain"] = sd
            if sd in FREE_EMAIL_PROVIDERS:
                raw_score += RISK_WEIGHTS["free_email_sender"]
                flags.append({"severity": "medium",
                               "text": f"Sent from free provider ({sd}) — companies use official domains"})

        # Links
        links = extract_links(email_text)
        tech["links_found"] = len(links)
        if len(links) > 5:
            raw_score += RISK_WEIGHTS["many_links"]
            flags.append({"severity": "medium",
                           "text": f"{len(links)} links found — unusually high for a job email"})

        # NEW: Credential stacking
        cred_count = count_credential_bait(email_text)
        tech["credential_bait_count"] = cred_count
        if cred_count >= 4:
            raw_score += RISK_WEIGHTS["fake_credential_stack"]
            flags.append({
                "severity": "high",
                "text": f"Credential stacking: {cred_count} prestigious names listed — real programs don't need this many name-drops",
            })
        elif cred_count >= 2:
            raw_score += RISK_WEIGHTS["fake_credential_stack"] // 2
            flags.append({
                "severity": "medium",
                "text": f"Multiple credential claims ({cred_count}) — verify each independently",
            })

        # NEW: Body impersonation (claims to be from brand but sender isn't)
        body_imp = detect_body_impersonation(email_text, sd)
        if body_imp:
            raw_score += RISK_WEIGHTS["body_impersonation"]
            flags.append({
                "severity": "high",
                "text": f"Body claims to be from {', '.join(body_imp).upper()} but sender domain is unaffiliated — likely impersonation",
            })
            tech["body_impersonation_targets"] = body_imp

        # NEW: Anonymous sender
        if detect_anonymous_sender(email_text):
            raw_score += RISK_WEIGHTS["anonymous_sender"]
            flags.append({
                "severity": "high",
                "text": "Anonymous sender — signed as generic 'HR/Internship Dept' with no verifiable company name",
            })
            tech["anonymous_sender"] = True

    # Layer 2: Domain/URL checks
    if url and url.strip():
        # Check if it's a redirect/tracking URL
        is_redirect, resolved_domain = is_tracking_redirect(url)
        if is_redirect:
            tech["is_tracking_redirect"] = True
            tech["resolved_domain"] = resolved_domain
            # If it resolves to a known legitimate domain, it's fine
            if resolved_domain and resolved_domain in LEGITIMATE_TRACKING_DOMAINS:
                flags.append({
                    "severity": "low",
                    "text": f"Tracking link (standard email marketing) — resolves to {resolved_domain}",
                })
            elif resolved_domain and resolved_domain in OFFICIAL_DOMAINS:
                flags.append({
                    "severity": "low",
                    "text": f"Redirect resolves to official domain: {resolved_domain}",
                })
            else:
                raw_score += RISK_WEIGHTS["tracking_redirect"]
                flags.append({
                    "severity": "medium",
                    "text": f"Redirected/shortened link — actual destination: {resolved_domain or 'unknown'}",
                })
            # Use resolved domain for further checks if available
            check_domain = resolved_domain or extract_domain(url)
        else:
            check_domain = extract_domain(url)

        tech["domain"] = check_domain

        if check_domain in OFFICIAL_DOMAINS:
            raw_score += TRUST_WEIGHTS["official_domain"]
            flags.append({"severity": "low", "text": f"Verified official domain: {check_domain}"})
        elif check_domain in LEGITIMATE_TRACKING_DOMAINS:
            # Known legit marketing platform — skip DNS checks
            flags.append({"severity": "low", "text": f"Known legitimate marketing platform: {check_domain}"})
        else:
            spf   = check_spf(check_domain)
            dkim  = check_dkim(check_domain)
            dmarc = check_dmarc(check_domain)
            tech.update({"spf": spf, "dkim": dkim, "dmarc": dmarc})

            if not spf:
                raw_score += RISK_WEIGHTS["no_spf"]
                flags.append({"severity": "medium", "text": "No SPF record — domain not authorised for email"})
            if not dkim:
                raw_score += RISK_WEIGHTS["no_dkim"]
                flags.append({"severity": "medium", "text": "No DKIM record — emails can be forged"})
            if not dmarc:
                raw_score += RISK_WEIGHTS["no_dmarc"]
                flags.append({"severity": "medium", "text": "No DMARC policy — no spoofing protection"})

            age = check_domain_age(check_domain)
            tech["domain_age_days"] = age
            if age is None:
                raw_score += RISK_WEIGHTS["domain_age_unknown"]
                flags.append({"severity": "medium", "text": "Domain age unverifiable — WHOIS lookup failed"})
            elif age < 30:
                raw_score += RISK_WEIGHTS["young_domain"] + 10
                flags.append({"severity": "high", "text": f"Domain only {age} days old — extremely new"})
            elif age < 180:
                raw_score += RISK_WEIGHTS["young_domain"]
                flags.append({"severity": "high", "text": f"Domain only {age} days old — scam domains are often newly registered"})

            ssl_ok, issuer = check_ssl(check_domain)
            tech["ssl_valid"] = ssl_ok
            tech["ssl_issuer"] = issuer
            if ssl_ok:
                raw_score += TRUST_WEIGHTS["tls_valid"]
            else:
                raw_score += RISK_WEIGHTS["no_ssl"]
                flags.append({"severity": "high", "text": "No valid SSL certificate — connection is insecure"})

            site_up = check_website(url)
            tech["website_active"] = site_up
            if not site_up:
                raw_score += RISK_WEIGHTS["no_website"]
                flags.append({"severity": "medium", "text": "Website unreachable — may be fake or burned"})

            imp = check_impersonation(check_domain)
            tech["impersonation_targets"] = imp
            if imp:
                raw_score += RISK_WEIGHTS["impersonation"]
                flags.append({"severity": "high",
                               "text": f"Domain impersonates: {', '.join(imp)}"})

    # Normalise
    raw_score  = max(0, raw_score)
    rule_score = min(100, int((raw_score / 180) * 100))  # 180 = practical max

    if ai_score is not None:
        # AI gets 65% weight, rules get 35% — AI understands nuanced language better
        final_score = int(ai_score * 0.65 + rule_score * 0.35)
        if ai_result and ai_result.get("flags"):
            existing = {f["text"] for f in ai_result["flags"]}
            flags = ai_result["flags"] + [f for f in flags if f["text"] not in existing]
        if ai_result and ai_result.get("checks"):
            tech.update(ai_result["checks"])
    else:
        final_score = rule_score

    final_score = max(0, min(100, final_score))

    if final_score < 30:
        risk_level, verdict = "LOW",    "LIKELY SAFE"
    elif final_score < 60:
        risk_level, verdict = "MEDIUM", "SUSPICIOUS — Verify Independently"
    else:
        risk_level, verdict = "HIGH",   "LIKELY SCAM — Do Not Engage"

    explanation = (ai_result.get("explanation", "") if ai_result else
                   ("Multiple high-risk signals detected." if final_score >= 60 else
                    "Some suspicious patterns detected — verify independently." if final_score >= 30 else
                    "Few suspicious signals — always verify before sharing personal info."))

    scam_type = ai_result.get("scam_type") if ai_result else None

    return {
        "risk_score":  final_score,
        "trust_score": 100 - final_score,
        "risk_level":  risk_level,
        "verdict":     verdict,
        "explanation": explanation,
        "scam_type":   scam_type,
        "flags":       flags,
        "checks":      tech,
        "ai_powered":  ai_score is not None,
        "positives":   ai_result.get("positives", []) if ai_result else [],
    }