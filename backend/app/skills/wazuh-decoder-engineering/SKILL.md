---
name: wazuh-decoder-engineering
description: >-
  Analyze raw logs that Wazuh cannot parse, design custom XML decoders
  to extract structured fields, and submit them via propose_detection
  for human review.  Use when alerts lack expected decoded fields or
  when onboarding new log sources.
allowed-tools: >-
  get_wazuh_alerts search_security_events get_wazuh_rules_summary
  propose_detection add_finding write_note
metadata:
  category: detection
  display_name: "Wazuh Decoder Engineering"
  standards: [nist-csf-2, mitre-attack]
  version: "1.0"
---

# Wazuh Custom Decoder Engineering

## 1. When to Create a Decoder

- Alerts show `decoder.name: null` or a generic decoder (e.g., `syslog`)
- Key fields missing from decoded data (`data.srcip`, `data.dstuser`, etc.)
- Onboarding a new log source not covered by stock Wazuh decoders
- Existing decoder extracts incomplete or incorrect fields

## 2. Decoder Anatomy

```xml
<decoder name="custom-appname">
  <parent>syslog</parent>
  <prematch>^appname: </prematch>
  <regex offset="after_prematch">(\S+) (\S+) (\S+) (.+)$</regex>
  <order>srcip, action, user, extra_data</order>
</decoder>
```

| Element | Purpose |
|---|---|
| `name` | Unique decoder name, lowercase with hyphens |
| `parent` | Parent decoder for chaining (syslog, json, etc.) |
| `prematch` | First-pass filter — only logs matching this proceed to regex |
| `regex` | Capture groups for field extraction (OS_Regex syntax) |
| `order` | Field names mapped to capture groups, in order |
| `plugin_decoder` | Optional: `JSON_Decoder`, `WindowsEventLog`, etc. |
| `type` | Optional: `syslog`, `firewall`, `ids`, `web-log`, `squid`, `ossec` |

## 3. Regex Syntax (OS_Regex)

Wazuh uses POSIX-like regex with these patterns:

| Pattern | Matches |
|---|---|
| `\S+` | Non-whitespace sequence |
| `\d+` | Digits |
| `\w+` | Word characters (alpha, digit, underscore) |
| `\.+` | Any characters (like `.*` in PCRE) |
| `\p` | Punctuation |
| `\s` | Whitespace |
| `(\S+)` | Capture group |
| `\\.` | Literal dot |

**Important**: OS_Regex is NOT PCRE. No `+?`, `{n,m}`, lookahead, or backreferences.

PCRE2 is available with:
```xml
<regex type="pcre2">(?P<srcip>\d+\.\d+\.\d+\.\d+)\s+(?P<action>\w+)</regex>
```

## 4. Decoder Hierarchy

```
syslog (parent)
  └── custom-app (child, prematch filters)
       └── custom-app-error (grandchild, further specialization)
```

- Parent decoders extract base fields (timestamp, hostname, program_name)
- Child decoders refine extraction for specific log formats
- Use `<prematch>` to route logs to the correct child decoder

## 5. Common Parent Decoders

| Parent | Use for |
|---|---|
| `syslog` | Standard syslog-formatted logs |
| `json` | JSON-structured logs (auto-extracts all keys) |
| `windows` | Windows Event Log (XML format) |
| (none) | Raw logs without syslog wrapper |

## 6. Design Process

1. **Collect samples**: Get 5-10 representative raw logs from `full_log` field
2. **Identify structure**: Find consistent patterns, delimiters, field positions
3. **Choose parent**: Match the log wrapper format
4. **Write prematch**: Create a unique prefix filter
5. **Write regex**: Extract fields with capture groups
6. **Map fields**: Use standard Wazuh field names where possible:
   - `srcip`, `dstip` — IP addresses
   - `srcport`, `dstport` — Ports
   - `srcuser`, `dstuser` — Usernames
   - `protocol` — Network protocol
   - `action` — allow/deny/drop/accept
   - `status` — success/failure
   - `url` — URLs
   - `id` — Event ID
   - `extra_data` — Catch-all for remaining data

## 7. Testing Guidance

The decoder should be validated with `wazuh-logtest`:
```
/var/ossec/bin/wazuh-logtest
```
Paste the raw log and verify all fields are correctly extracted.

## 8. File Location

Custom decoders go in: `/var/ossec/etc/decoders/local_decoder.xml`

**Never** modify stock decoder files in `/var/ossec/ruleset/decoders/`.

## 9. Output

Submit the decoder using:
```
propose_detection(
    title="Custom decoder: [app-name] log parsing",
    rule_format="wazuh_decoder",
    rule_body="<full XML decoder>",
    rationale="Why this decoder is needed, what fields it extracts, sample logs tested",
    type="decoder"
)
```

Include in the finding:
- Sample raw logs that triggered the need
- Expected vs actual field extraction
- Testing results from wazuh-logtest (if available)
- Impact: which rules will benefit from the new decoder
