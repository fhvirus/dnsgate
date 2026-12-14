# Research directions

Starting points, not a finished bibliography. Check every citation (venue, year, numbers)
before it goes on a slide.

## Literature review

For each direction: what the slide should answer, then candidate sources.

### 1. Malicious-domain detection without an LLM (the baseline we have to beat)
What features and reputation systems already catch bad domains, and how well?
- Antonakakis et al., "Building a Dynamic Reputation System for DNS" (Notos), USENIX Security 2010
- Bilge et al., "EXPOSURE: Finding Malicious Domains Using Passive DNS Analysis", NDSS 2011
- Plohmann et al., "A Comprehensive Measurement Study of Domain Generating Malware", USENIX Security 2016

### 2. Blocklist coverage and delay (why unknown domains matter)
How long do phishing domains live, and how late do blocklists list them? This backs the
lead-time experiment.
- Oest et al., "Sunrise to Sunset: Analyzing the End-to-end Life Cycle and Effectiveness of
  Phishing Attacks at Scale", USENIX Security 2020
- Oest et al., "PhishTime: Continuous Longitudinal Measurement of the Effectiveness of
  Anti-phishing Blacklists", USENIX Security 2020
- Kührer et al., "Paint it Black: Evaluating the Effectiveness of Malware Blacklists", RAID 2014
- Bouwman et al., "A different cup of TI? The added value of commercial threat intelligence",
  USENIX Security 2020

### 3. Look-alike domains
How common are typo-, combo- and homograph squatting, and how are they detected?
- Szurdi et al., "The Long 'Taile' of Typosquatting Domain Names", USENIX Security 2014
- Kintis et al., "Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse", CCS 2017
- Homograph / IDN measurement papers (search: "homograph domain measurement IDN")
- Unicode Technical Standard #39 (confusables); dnstwist (permutation tool, for eval data)

### 4. Content-based phishing detection
Detection from what the page shows rather than from the domain name.
- Lin et al., "Phishpedia: A Hybrid Deep Learning Based Approach to Visually Identify
  Phishing Webpages", USENIX Security 2021 (brand logo vs. domain mismatch)
- Liu et al., "Inferring Phishing Intention via Webpage Appearance and Dynamics"
  (PhishIntention), USENIX Security 2022
- Invernizzi et al., "Cloak of Visibility: Detecting When Machines Browse a Different Web",
  IEEE S&P 2016 (our cloaking gap)
- Miramirkhani et al., "Dial One for Scam: A Large-Scale Analysis of Technical Support
  Scams", NDSS 2017 (browser lockers: history manipulation, fullscreen, alert loops)
- Content farms: 終結內容農場 / Content Farm Terminator (community list); search for
  content-farm measurement papers

### 5. LLMs for security classification (positions our method)
- Bui et al., "A Systematic Comparison of Large Language Models Performance for Intrusion
  Detection", Proc. ACM Netw. (CoNEXT) 2024 (the paper we have: prompting is weak, RAG and
  small fine-tuned models do better, accuracy drops on zero-day, cloud privacy risk)
- Koide et al., LLM-based phishing site detection (search: "Koide ChatGPT phishing detection")
- Recent LLM phishing / URL classification papers, 2024-2026 (search arXiv, USENIX, NDSS)

### 6. Prompt injection against LLM-integrated apps
- Greshake et al., "Not what you've signed up for: Compromising Real-World LLM-Integrated
  Applications with Indirect Prompt Injection", AISec 2023
- Prompt-injection benchmarks and defenses (search: "indirect prompt injection benchmark")

### 7. Evaluation methodology
- Arp et al., "Dos and Don'ts of Machine Learning in Computer Security", USENIX Security 2022
  (sampling bias, base-rate fallacy, temporal snooping)
- Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against
  Manipulation", NDSS 2019 (our benign source and top list)

### 8. Protective DNS and breakage (deployment side)
- NSA & CISA, "Selecting a Protective DNS Service" (2021)
- UK NCSC Protective DNS annual reports (scale and impact numbers)
- Mandalari et al., "Blocking Without Breaking: Identification and Mitigation of
  Non-Essential IoT Traffic", PETS 2021 (relevant to the "something stopped working" button)
- Prior project: THE-EPIC-BATTLE-OF-204 (DNS proxy + OpenAI Moderation); cite as related work

## Market data

Aim for TAM -> SAM -> SOM with a cited source at every step.
- **Threat volume**: APWG Phishing Activity Trends reports; FBI IC3 annual report; Verizon
  DBIR; Taiwan 165 anti-fraud statistics (內政部警政署 165 全民防騙網); TWCERT/CC reports
- **Market size**: analyst reports on "DNS security" / "protective DNS" / "DNS filtering"
  markets (MarketsandMarkets, Grand View Research, etc.; usually only the summary is free,
  so cite the summary figure and say so)
- **Target population in Taiwan**: NCC broadband subscriber statistics; TWNIC 台灣網路報告
  (household internet use); Ministry of Education school and student counts
- **Willingness to pay / demand**: competitor pricing pages (NextDNS, DNSFilter, Cloudflare
  Zero Trust, Cisco Umbrella, CleanBrowsing, 中華電信色情守門員); parental-control surveys
  (e.g. Pew Research on parents and children's technology); Pi-hole/AdGuard Home GitHub stars
  and Docker pulls as a DIY-demand proxy; government PDNS programs (NCSC, CISA) as
  evidence that institutions buy this
- **Cost side**: our measured tokens/call x share of queries reaching the LLM x provider
  price = cost per user per month; first upper bound from published DNS figures in
  [results](results.md#cost-per-device-per-month)

## Baselines and second opinions

| Service | What it judges | Use |
|---|---|---|
| Google Web Risk / Safe Browsing | URL/domain reputation (phishing, malware) | strongest phishing baseline |
| Cloudflare 1.1.1.2 / 1.1.1.3, Quad9, AdGuard DNS Family, CleanBrowsing | filtering resolvers | query the eval set through them; blocked = their verdict. Cheap and close to our setup |
| VirusTotal, urlscan.io | domain/URL reports | spot checks (tight free-tier limits) |
| URLhaus, OpenPhish, PhishTank | feeds | dataset sources, lead-time comparison |
| OpenAI Moderation | text: sexual, violence, ... (free) | `adult` baseline; resists injection |
| Google Cloud Natural Language (classifyText, moderateText) | text content categories | category baseline |
| Azure AI Content Safety, AWS Comprehend | text moderation | alternatives |
| Llama Guard, ShieldGemma, Granite Guardian | open-weight safety classifiers | local option, privacy |
| Prompt Guard and similar injection detectors | prompt-injection detection | flag pages that try to manipulate the verdict |

## Systematic coverage

Instead of adding a rule for each trick someone thinks of, derive the checks from existing
taxonomies and from measured errors.

Starting point for scale and focus: **MITRE ATT&CK** for what attackers do that we should
catch; **OWASP Top 10 for LLM Applications** (prompt injection, sensitive information
disclosure, unbounded consumption = our cost DoS) and **MITRE ATLAS** for attacks on dnsgate
itself; **OWASP Top 10** for the admin page. Comparisons with products go in the report.

1. **Threat side: an attack-technique x pipeline-stage matrix.** Rows are techniques from
   MITRE ATT&CK, e.g. T1566 Phishing, T1583.001 Acquire Infrastructure: Domains, T1568 Dynamic
   Resolution (DGA, fast flux), T1189 Drive-by Compromise; plus squatting types (typo, combo,
   homograph, bitsquatting) and evasions (cloaking, injection, bait-and-switch). Columns are our
   stages (manual lists, blocklists, look-alike check, top list, cache, LLM name-only, LLM with
   page). Each cell says whether and how the stage catches it, and an empty row is a known gap.
   This becomes a slide and links to the threat model.
2. **Content side: an existing category taxonomy.** Commercial filters (Cloudflare Gateway,
   Cisco Umbrella, FortiGuard, zvelo) and advertising (IAB Tech Lab Content Taxonomy) publish
   category lists. Mapping ours onto one makes results comparable with those products and
   stops the category list from drifting.
3. **Data side: error-driven rules.** Run the eval, group false negatives and false positives
   by cause (dead page, cloaked, look-alike, parked, CDN host, ...), and add a check only for
   clusters that are large. Feature-based detectors in the literature (lexical, DNS, WHOIS age,
   hosting, certificate transparency) give a list of candidate signals to pull from.

How others do it:
- **Commercial** (NextDNS, DNSFilter, Cloudflare Gateway, Umbrella): threat-intel feeds plus
  ML on passive DNS and newly registered domains, plus crawled-content categorizers with
  fixed taxonomies. Many also offer "block newly registered domains" as a blunt rule.
- **FOSS** (Pi-hole, AdGuard Home, Blocky, Technitium): lists only, regex/wildcard rules, no
  content judgment. Enterprise resolvers (BIND, Unbound, PowerDNS, Knot) consume **RPZ**
  feeds, which is the standard way to deliver DNS firewall policy.
- **Literature**: see directions 1-4 above (reputation systems, squatting measurement,
  content/visual phishing detection).


## List-disagreement evaluation

Compare OISD with StevenBlack's unified hosts (Pi-hole's default list; Pi-hole itself does not
curate one): A \ B, B \ A, and A ∩ B.
- What it gives: hard cases where expert curators disagree, and an agreement score for the LLM
  against each list without hand labels.
- Caveats: differences mostly reflect **scope** (OISD avoids breakage; lists differ in which
  ad/tracker hosts they include), not errors. Neither list is ground truth. Most entries are
  ad/tracker hostnames with no homepage, so the fetch fails and the LLM judges the name only.
  Many entries are dead.

Workflow:
1. **Snapshot** OISD (small and big) and StevenBlack unified hosts on the same day; save the
   files and their hashes under `eval/data/lists-YYYYMMDD/`.
2. **Normalize**: lowercase, strip trailing dots, drop `localhost`/IP entries, convert every
   format to one hostname per line. Keep a second view at eTLD+1, since lists differ in how many
   subdomains of one site they list.
3. **Diff**: A \ B, B \ A, A ∩ B at both levels; report the sizes.
4. **Liveness**: resolve every name; record the NXDOMAIN rate per set and drop dead names.
5. **Sample** about 100 names per set, at most one per eTLD+1 so one ad network does not
   dominate.
6. **Classify** with lists, top list and cache disabled (`dnsgate classify`, or `dnsgate eval`
   with an empty-list config), twice: name only and name + page. Record category, confidence,
   fetch success, tokens.
7. **Hand-label** the same sample: two people independently, following a short written guide
   for our categories; report Cohen's kappa and resolve disagreements.
8. **Report**: agreement of the LLM with each list on each set; precision/recall against the
   hand labels; confusion per category; fetch-failure rate.
9. **Re-snapshot** after 1-2 weeks: names newly added to B that were in A \ B, and whether the
   LLM had already flagged them (lead time).
