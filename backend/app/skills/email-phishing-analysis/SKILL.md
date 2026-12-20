---
name: email-phishing-analysis
description: >-
  Analyze suspicious emails for phishing indicators — header anomalies,
  URL extraction and reputation, attachment hashing, BEC patterns,
  impersonation detection.  Use for email-security alerts and
  user-reported phishing.
allowed-tools: >-
  get_case add_finding add_entities link_mitre query_opencti write_note
metadata:
  category: detection
  display_name: "Email & Phishing Analysis"
  standards: [mitre-attack, nist-csf-2, nist-800-61r3]
  version: "1.0"
---

# Email & Phishing Analysis Procedure

## 1. Header Analysis

Extract and evaluate email headers for anomalies:

| Check | What to look for |
|---|---|
| SPF result | `spf=pass` expected; `fail`/`softfail` = spoofed envelope sender |
| DKIM result | `dkim=pass` expected; `fail` = tampered body/headers |
| DMARC result | `dmarc=pass` expected; `fail` = domain alignment problem |
| From vs Reply-To | Mismatch suggests reply hijacking |
| From vs Envelope | Display name impersonation with different envelope |
| X-Originating-IP | External IP when impersonating internal sender |
| Received chain | Unexpected relays, mismatched hostnames |
| Message-ID domain | Should match sender domain |
| Date anomalies | Sent in the future or far in the past |
| X-Mailer / User-Agent | Unusual or forged client strings |

## 2. URL Analysis

For every URL found in the email body and attachments:

1. Extract all URLs including those in HTML `href`, `src`, and plaintext
2. Check for typosquatting: compare domain to known legitimate domains
   - Character substitution (rn → m, 1 → l, 0 → O)
   - Homoglyph attacks (Cyrillic а vs Latin a)
   - Subdomain abuse (login.microsoft.com.evil.com)
3. Check domain age — recently registered domains (< 30 days) are suspicious
4. Look for URL shorteners (bit.ly, tinyurl, etc.) — these hide the true destination
5. Query each extracted domain/URL through `query_opencti` for threat intelligence
6. Record all extracted URLs as entities: `add_entities(type="url", value=..., role="observed")`

## 3. Attachment Analysis

For attachments mentioned or referenced in the alert:

1. Identify attachment by filename and hash values (MD5, SHA256)
2. Check file extension vs content type mismatch (e.g., `.pdf.exe`)
3. Look for high-risk extensions: `.exe`, `.scr`, `.js`, `.vbs`, `.ps1`, `.bat`, `.cmd`, `.msi`, `.dll`, `.hta`, `.wsf`
4. Double extensions: `document.pdf.exe`, `report.xlsx.scr`
5. Password-protected archives: common in malware delivery
6. Macro-enabled Office: `.docm`, `.xlsm`, `.pptm`
7. Query hashes through `query_opencti` for known malware matches
8. Record hashes as entities: `add_entities(type="hash", value=..., role="observed")`

## 4. BEC (Business Email Compromise) Detection

Watch for these patterns:

| Pattern | Indicators |
|---|---|
| **CEO fraud** | Impersonates executive, urgent wire transfer request, reply-to external |
| **Invoice fraud** | Changed bank details, vendor impersonation, "updated payment info" |
| **Account compromise** | Legitimate account, unusual sending patterns, internal spearphishing |
| **Attorney impersonation** | Legal urgency, confidentiality pressure, end-of-day deadlines |
| **Reply-chain hijack** | Injected into existing thread, subtle sender change |

BEC red flags:
- Urgency or time pressure language
- Requests to bypass normal procedures
- Request for secrecy or confidentiality
- Financial transaction requests
- Changes to payment methods or destinations
- Grammar/tone inconsistent with supposed sender

## 5. Classification

Classify the email into one of these categories:

| Category | Criteria |
|---|---|
| **Phishing — Credential** | Contains link to fake login page, targets credentials |
| **Phishing — Malware** | Contains malicious attachment or download link |
| **BEC** | Business email compromise attempt (no malware, social engineering) |
| **Spearphishing** | Targeted phishing with personalized content |
| **Spam** | Unsolicited but not malicious |
| **Legitimate** | False positive, genuine email |

## 6. MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1566.001 | Spearphishing Attachment |
| T1566.002 | Spearphishing Link |
| T1566.003 | Spearphishing via Service |
| T1534 | Internal Spearphishing |
| T1598 | Phishing for Information |
| T1598.002 | Spearphishing Attachment (for info) |
| T1598.003 | Spearphishing Link (for info) |

## 7. Output

Write a finding with:
- **Title**: "Email analysis: [classification] — [subject line summary]"
- **Body**: Structured analysis with header results, URL findings, attachment findings, BEC indicators
- **Confidence**: 0.0-1.0 based on indicator strength
- **Standard refs**: NIST-CSF-2:DE.AE, NIST-800-61r3:Detection

Extract all IOCs as entities:
- Sender email → type: email, role: attacker
- URLs → type: url, role: observed
- Domains → type: domain, role: observed
- IP addresses → type: ip, role: observed
- File hashes → type: hash, role: observed
- Impersonated identity → type: user, role: victim

Link relevant MITRE techniques via `link_mitre`.
Write analysis summary to workspace via `write_note(key="email-analysis")`.

## 8. Recommended Actions

Based on classification:
- **Phishing/BEC confirmed**: Block sender domain, quarantine similar emails, notify affected users
- **Credential phishing**: Force password reset for any users who clicked
- **Malware delivery**: Quarantine attachment hash org-wide, check for downloads
- **Internal spearphishing**: Investigate compromised sender account
