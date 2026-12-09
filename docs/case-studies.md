# Case studies: failures found by hand and what we changed

Domains we tried by hand while testing, where the verdict was wrong, why, and the fix.
Model for all runs: `gemini-3.5-flash-lite` through Gemini's OpenAI-compatible endpoint
(2026-12-09). Each run is a single sample; none of this replaces `dnsgate eval`.

The pattern in all three: the model was not the weak part. It judged what we gave it, and
we gave it the wrong input. That supports the project's claim that LLMs are useful for this
task *when used correctly*: most of the work is in feeding the model the right evidence.

## 1. Phishing page on a free site builder (allowed → blocked)

`00387sfyrukkuyuyfygfmank85387sfyruk5387sfyrukkuyuyfygfmank8538.weeblysite.com`, a fake
"Sign in to access AT&T Mail" page built with Weebly.

**Before:** `llm:suspicious`, allowed. Explanation: "a third-party site builder pattern for a
generic parked or not-found page".

Three separate causes; any one alone would have let it through:

| Cause | Detail | Fix |
|---|---|---|
| The LLM judged the wrong site | Verdicts were keyed by registrable domain (eTLD+1). `weeblysite.com` is not a private suffix in the PSL, so the hostname was cut to `weeblysite.com`: the LLM fetched Weebly's own front page, and every Weebly user site shared that one verdict | Classify and cache the **full hostname** (`policy.py`, `gateway.py`) |
| The page text was empty | Weebly ships the page content as JSON inside a `<script>` and draws it with JavaScript. The fetcher drops `<script>`, so the LLM got 0 characters. The raw HTML did contain `"insert":"Sign in to access AT&T Mail "` | Extract **human-readable strings from inline scripts** and add them after the visible text as `Text found in scripts: …` (`fetch.py`) |
| `suspicious` did not block | It was not in `block_categories` | Added `suspicious` to `block_categories` in `policy.yaml` |

**After:** `phishing`, confidence 1.0, blocked. Reason: "The domain uses a random string on a
free hosting platform to host a fake AT&T login page."

We rejected a hardcoded list of site-builder domains: it would be a rule doing the model's
job, and it misses every builder not on the list.

## 2. guthib.com (false positive, unresolved)

A harmless joke site: its whole page is "You spelled it wrong."

**Verdict:** `phishing`, 0.9–0.95, blocked. The model did see the page text. It discounts it
because the prompt marks page text as untrusted, and the old `phishing` description listed
"brand impersonation", which a misspelled brand name fits.

**Tried:**
- Prompt line: "A name that merely resembles a brand is suspicious; call it phishing only
  when the page imitates that brand or asks for credentials or payment." Kept, but no visible
  effect on this domain.
- Rewording the `phishing` / `suspicious` descriptions (scratch config only): the verdict
  flipped between `phishing` and `suspicious` over two runs. Not applied; needs `dnsgate eval`.

It is blocked either way, since `suspicious` now blocks. Open question: do we want to block
lookalike names with no harmful page at all?

## 3. Confidence is not a probability

guthib.com got 0.95 while being wrong. The confidence is the model's own claim, not a
measured probability. The admin page now shows it next to the explanation so it can be
compared with outcomes; measuring calibration on the labelled dataset is a TODO.

## Costs of these changes

- **Privacy:** the provider now sees full hostnames, not only the registrable domain.
  Subdomains can carry tracking tokens or device names (dynamic DNS). See the
  [threat model](threat-model.md) (A2).
- **LLM calls:** every unknown hostname is its own call and cache entry, so `www.x.com` and
  `x.com` are judged separately. Top list and blocklists still stop popular and ad domains
  before the LLM. Not yet measured on real browsing. Capped afterwards at 10 hostnames per
  registrable domain per TTL, then one shared verdict, so random subdomains cannot run up
  the bill; see [design](design.md#hostnames-vs-registrable-domain) for what that gives up.
- **Script strings:** on JavaScript-only pages (wix.com, youtube.com) they add some noise,
  e.g. error messages. On pages with visible text they are cut off by `max_chars`, since they
  come last. Effect on false positives not yet measured.
