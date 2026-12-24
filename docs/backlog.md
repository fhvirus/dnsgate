# Design backlog

Open work first, then ideas nobody has scheduled. Reading lists are in [research](research.md);
small code notes in [minor issues](minor-issues.md).

## Not done by the final submission

- Evaluation: page snapshots, harder benign set, realistic base rate, more categories (ads,
  adult, gambling), a real trace with 3-5 users
- Check `min_confidence: 0.85` (tuned on the eval data) on a fresh dataset with benign names
- Baselines: OISD only, lexical model, local model, Google Web Risk
  ([research](research.md#baselines-and-second-opinions))
- Decide the "under discussion" threats (cost DoS, bypass, privacy against the admin) and
  close the A1 gaps ([threat model](threat-model.md#in-scope)); document provider data retention
- Code: answer private reverse zones locally, query log retention, `query_log(ts)` index, keep
  the partial page on fetch timeout, IPv6 fetch
- Warn instead of block when `suspicious` rests on the name alone

## Ideas

- **Look-alike domains**: deterministic check before the LLM. Compare the unknown eTLD+1
  against the top list and an admin "protected brands" list (e.g. the campus's own
  domains) by Unicode confusable skeleton (UTS #39), punycode/IDN, edit distance 1-2 and
  brand-as-substring (combosquatting); block outright or pass "looks like X" to the LLM as
  evidence. Eval: dnstwist permutations of top-list and protected domains
- **Defaults**: `hold` mode; block `phishing`, `malware` by default; `suspicious` logged,
  never blocked (the example `policy.yaml` blocks it for now: see
  [case studies](case-studies.md)); ads/tracking via OISD rather than the LLM
  (ad hosts rarely have a homepage)
- **Setup wizard**: presets Security (default), Family (+adult, gambling),
  Privacy (+ads/tracking lists); pick LLM endpoint (cloud minimized / local); protected brands
- **Admin page** (`src/dnsgate/admin.py`):
  - done: query log with allow/block filter, reason, the LLM's confidence and explanation;
    auto-refresh; live editor for the prompt, categories and threshold
  - add/remove allow and block entries (needs CSRF token and `Host` check first)
  - "Something stopped working": blocks in the last N minutes for this client (from
    `query_log`), one click to allow for 1 h or for good
  - grant or reject unblock requests from the block page in one click (today: edit `allow`)
  - filter by client and reason
  - analytics: block rate over time, by reason/category, LLM calls, tokens and cost
  - future: alerts when block rate leaves its baseline; bisect tool for breakage
- **Classification**: today one call per domain, one shared system prompt, categories as
  one-line descriptions in `policy.yaml`, single label. Consider multi-label output
  (`[{category, confidence}]`) and few-shot examples per category; per-category prompts
  only if one category's precision stays bad
- **Moderation signals**: evaluate Llama Guard / ShieldGemma (local) and OpenAI Moderation
  as an injection-resistant second opinion for `adult`
- **Systematic coverage**: map attacks we detect to MITRE ATT&CK, attacks on dnsgate itself
  to OWASP Top 10 for LLM Applications / MITRE ATLAS (and OWASP Top 10 for the admin page);
  comparisons with products go in the report
  ([research](research.md#systematic-coverage))
- **List-disagreement eval**: OISD vs. StevenBlack (Pi-hole default) set differences
  ([workflow](research.md#list-disagreement-evaluation))
- **Two-axis verdict**: one call returns `threat` (benign/phishing/malware/suspicious) and
  `content` (benign/adult/gambling/ads_tracking/content_farm/...); block if either is in
  `block_categories`. Fixes "gambling site that also phishes" being allowed when only
  security categories are blocked
- **`content_farm` category** (not blocked by default); compare with the 終結內容農場
  (Content Farm Terminator) list. Misinformation stays out of scope: judging truth per site
  is unreliable and contentious
- **Scam-page script signals**: regex over raw `<script>` text before it is stripped
  (`pushState`/`replaceState` inside a `popstate` handler, `onbeforeunload`,
  `requestFullscreen`, alert loops); pass hits to the LLM as evidence, not as a verdict.
  Strong for tech-support scams / browser lockers, weak for credential phishing; misses
  external and obfuscated JS. JS rendering only after the sandbox requirements above
- **Report limitations**: no message to the user while held or blocked (DNS cannot carry
  one; an HTTPS block page needs a client-trusted CA); deployment next to an org's DNS is
  out of PoC scope (PoC is a plain forwarder)
