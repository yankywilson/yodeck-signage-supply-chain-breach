# Yodeck Signage Supply Chain Breach — Independent Analysis

A verification-first intelligence report on the **2026-12-19 breach of the Yodeck digital-signage cloud**, in which attacker code was pushed to customer screens, used for **browser cryptomining**, and used to **flood third-party hosts**. Includes a static teardown of the mining library, an infrastructure cluster map, and a deployable detection pack.

![TLP:CLEAR](https://img.shields.io/badge/TLP-CLEAR-white)
![Status](https://img.shields.io/badge/status-verified-brightgreen)
![Last updated](https://img.shields.io/badge/last%20updated-2026--12--22-blue)
![Detections](https://img.shields.io/badge/detections-12%20YARA%20%7C%2010%20KQL%20%7C%2042%20Suricata-brightgreen)

**Classification:** TLP:CLEAR · ICD-203 estimative language · every finding tagged **PUBLISHED / NOVEL / CORROBORATED / EXCLUDED** · independently verified (72 claims re-checked)

> **Static analysis only.** No sample was executed. No attacker host was contacted directly. This repository contains **no malware samples, no decoded source, and no customer identities**. Files are referenced by hash.

---

## Start here — by role

| If you are a… | Read |
|---|---|
| **CISO / risk / vendor management** | [BLUF](#bluf) → [Security briefing](#1-security-briefing) → [Strategic intelligence](#2-strategic-intelligence) |
| **CTI analyst / IR lead** | [Operational intelligence](#3-operational-intelligence) → [Gaps and limits](#7-intelligence-gaps-and-limits) |
| **SOC / threat hunter** | [Tactical intelligence](#4-tactical-intelligence) → [Detections](#6-detections) → [`detections/`](detections) |
| **Signage owner / IT admin** | [Defender guidance](#5-defender-guidance) |
| **Signage vendor** | [Guidance for vendors](#5d-for-signage-vendors) |

### Tag key

| Tag | Meaning |
|---|---|
| **PUBLISHED** | Stated by the vendor, the press, a researcher or a public record. A PUBLISHED vendor statement means "the vendor said it", not "it is verified". |
| **NOVEL** | Found in this research: from one affected Yodeck customer's player memory, from static analysis of recovered files, or from third-party datasets not cited by the vendor or press. |
| **CORROBORATED** | Two independent sources agree. |
| **EXCLUDED** | Checked and ruled out. |
| **(single source)** | Rests on one source. The independent verifier re-read that source and confirmed it says what is reported, unless marked otherwise. |
| **(unverified)** | Not confirmed by the independent verification pass: either not checked, only partly confirmed, or background context the verifier did not re-fetch. |

**Wording.** "Claimed" = a vendor or executive says it. "Reported" = trade press says it. "Confirmed" = stated in the vendor's own public channel or an official record. Likelihood words follow ICD-203. Confidence (low / moderate / high) is always a separate sentence.

---

## BLUF

- **What happened.** On 2026-12-19 an unauthorised party got into Yodeck's cloud and pushed what Yodeck calls "a malicious widget" to customer screens. PUBLISHED [S1][S5]. Customers and the SignageList record describe the screens **mining cryptocurrency** and, from about 02:00 UTC on Dec 20, **flooding an attacker host**. PUBLISHED [S6][S8].
- **The mining code is a public service, not the attacker's own.** The miner is likely the long-running public **Crypto Webminer** library. Both IPs on Yodeck's block list belong to that service, **not to the attacker**. Confidence is moderate. NOVEL + CORROBORATED [S27][S63].
- **The attacker's own infrastructure is the `pwnd[.]click` family.** It was registered on 2026-11-15, 34 days before the push. One subdomain served a page titled **"Yodeck Fleet DDoS Control"**; since Dec 22 it shares a VPS with a page aimed at a second signage product. NOVEL [S60][S62].
- **The flood code was not recovered.** The widget package was locked by the vendor before it could be collected. The public library contains **no DDoS, command-execution or data-theft code**. The attacker's wrapper (flood logic, wallet) remains unknown. NOVEL, confirmed by the verifier.
- **The money was likely in the flood, not the mining.** Estimated mining income is tens of dollars a day per 10,000 screens. The fleet was likely measured against public DDoS "dstat" endpoints. Confidence is low to moderate.
- **Yodeck's disclosure widened three times in about 26 hours**, ending with possibly copied password hashes, player Wi-Fi and proxy credentials, and an altered login-page script. PUBLISHED [S1][S5].
- **This was likely one actor working across several signage platforms.** The trade press reports six CMS platforms infiltrated, including **Ez Ad TV** and **NoviSign**, from Dec 16. PUBLISHED (single source) [S10]. This research's infrastructure findings fit that report. Confidence is moderate. Attribution to any person or group is not supported.

---

## 1. Security briefing

### What happened

| Step | What we know | Tag |
|---|---|---|
| Entry | Yodeck's own Incident Report names a **file-conversion component** as the first step on Dec 19, then access to the main platform. Yodeck management told the trade press it was a **specially crafted uploaded file**. Exploit details are not public. | PUBLISHED, CORROBORATED by the press (vendor-origin) [S5][S9] |
| Push | A malicious widget was scheduled to players at **21:23:48 UTC on Dec 19**. | NOVEL |
| Mining | From about **22:00 UTC** customers saw players calling 202.61.204[.]169 on **TCP 10007** about once a minute. | CORROBORATED for onset [S6][S15] |
| Flood | From about **02:00 UTC on Dec 20** one customer's players flooded `ddos.pwnd[.]click` at thousands of requests an hour. | PUBLISHED (single source) [S6] |
| Second surface | Yodeck says a **script on its login page was altered** to target session cookies. Files restored, all sessions revoked. | PUBLISHED [S5] |
| Containment | Content updates disabled at 01:13 UTC Dec 20. Dashboard back at 01:48 UTC Dec 22 from a backup taken 02:07 UTC Dec 19. | PUBLISHED [S1] |

### Who is affected

- **Yodeck customers** with players online on Dec 19-20. No count of affected customers, players or countries has been published. PUBLISHED [S1][S9].
- The only figures are trade-press: about **350,000 active licences** and **98 percent of players** running again by Dec 21 afternoon (European time). PUBLISHED (single source) [S9].
- User reports came from at least eight countries or territories. PUBLISHED [S15] (unverified).
- **Third parties** whose hosts were flooded, including public dstat measurement endpoints. PUBLISHED [S3].
- **Account holders** whose names, emails, phone numbers, billing and shipping addresses and device locations Yodeck confirms were accessed. PUBLISHED [S1].
- **Other signage platforms.** The trade press reports at least six CMS platforms infiltrated by one actor. PUBLISHED (single source) [S10].

### Known versus not known

| Known | Not known |
|---|---|
| A widget reached players through the normal content channel. PUBLISHED [S1] | How converter access became platform-wide access. |
| The widget's delivery path, IDs and schedule time. NOVEL | What the widget package contained. Not recovered (HTTP 403). |
| The miner library and its three pool endpoints. NOVEL | The attacker's wrapper: flood code, wallet, throttle. |
| The attacker registered `pwnd[.]click` on 2026-11-15. NOVEL [S60] | Who the attacker is. Attribution not supported. |
| Data categories confirmed accessed. PUBLISHED [S1][S5] | Whether data was copied out, and how much. |
| LAN access by the widget cannot be ruled out, per Yodeck. PUBLISHED [S5] | Whether any player touched the customer LAN. |

### Current risk (as of 2026-12-22)

- **Players.** Yodeck reports most players recovered. Android and webOS players were still being recovered at 01:48 UTC on Dec 22. PUBLISHED [S1].
- **Credentials.** Anything stored in a Yodeck account (third-party tokens, dashboard URLs, credentials inside HTML apps, player Wi-Fi and proxy settings) should be treated as exposed. PUBLISHED [S4][S5].
- **Live attacker infrastructure.** On Dec 22 the flood host moved off Cloudflare onto the same VPS as a page aimed at another signage product. The actor is still operating. NOVEL.
- **Phishing.** Confirmed contact and billing data supports targeted phishing of signage administrators. Likely. Confidence is moderate.
- **More vendors.** Further attempts against signage vendors in the next 30 days are likely. Confidence is moderate, given the reported six-platform spread and the new host.

### Key judgments

| # | Judgment | Likelihood | Confidence | Basis |
|---|---|---|---|---|
| K1 | The mining component was the public Crypto Webminer library. | Likely | Moderate | 14 block-list domains and both IPs form that service's cluster; recovered library endpoints match the block-list IPs and ports. NOVEL + CORROBORATED |
| K2 | The reported port-10007 "beacon" was the miner's pool socket, not attacker C2. | Likely | Moderate | perfektweb.js hard-codes `lokilokithree[.]de:10007`, which resolved to 202.61.204[.]169; the IP is the service's server; no 60-second timer exists in the library. NOVEL |
| K3 | Players ran the perfektweb.js variant. | Likely | Moderate | Yodeck's ports 10007 + 10008 equal perfektweb's two endpoints; karma.js would use 10006. NOVEL |
| K4 | The flood came from separate attacker code, not from the library. | Almost certainly | High (for the build analysed) | No flood, command or target-list code in any decoded layer; re-checked by the verifier. NOVEL |
| K5 | The attacker's control and flood infrastructure sat on `pwnd[.]click`. | Very likely | Moderate | Registry date, flood reports, "Yodeck Fleet DDoS Control" page title. NOVEL |
| K6 | `pwnd[.]click` was prepared at least a month in advance. | Almost certainly | High | Registry creation 2026-11-15T19:10:58Z. NOVEL [S60] |
| K7 | The fleet was measured on public dstat endpoints. | Likely | Moderate | Two block-list hosts are request-count / dstat endpoints by published description. PUBLISHED [S35][S36] |
| K8 | Flood capacity, not mining, was the main value. | Likely | Low | Mining estimate below US$35 a day per 10,000 players; flood capacity has market value. Assessment |
| K9 | Entry was through a file-conversion component. | Likely | Moderate | Vendor Incident Report plus vendor management on the record to the press; both trace to Yodeck. PUBLISHED, CORROBORATED by the press |
| K10 | A malicious HTML App on a Raspberry Pi player was technically unable to reach LAN web services. | Unlikely | Moderate | Yodeck's own docs give HTML Apps filesystem access, unrestricted cross-origin requests and a local HTTP proxy. The docs name no platform but point to Pi players for testing. PUBLISHED [S17][S18] |
| K11 | One actor targeted several signage platforms, including Yodeck, Ez Ad TV and NoviSign. | Likely | Moderate | Trade press citing Yodeck analysis that includes the wallet (single source) [S10]; independently, an attacker subdomain served a page aimed at Ez Ad TV. NOVEL |
| K12 | Screenly's Dec 21 probes were part of the same campaign. | Roughly even chance | Low | Timing and payload style only; Screenly reports no compromise and is not on the reported list of six. PUBLISHED [S11] |
| K13 | This is the first public case of a signage SaaS backend pushing attacker code to a large share of its fleet. | Likely | Low | Based on a null result: searches of incident aggregators and press found no earlier case. Absence of evidence is weak evidence. |

---

## 2. Strategic intelligence

### Signage-as-a-service is a software supply chain

A cloud signage vendor holds a **standing, pre-authorised deployment channel** into thousands of customer networks. Screens sit in lobbies, shops and factories. They run continuously, on business IP addresses with clean reputations. Few are watched by a SOC.

- Yodeck's docs describe an "HTML App" as a ZIP with an `index.html`. It is delivered to every player like an image or video, unpacked locally, and loaded in the player's web viewer. PUBLISHED [S19] (unverified).
- Changes reach players after the account user presses "Push Changes". PUBLISHED [S19] (unverified).
- Players keep schedules and media locally and can run offline for about 30 days. PUBLISHED [S21] (unverified).

**Assessment.** An attacker with write access to the backend that generates schedules needs **no player-side exploit**. Very likely. Confidence is high. This follows from the vendor's own description of the delivery path.

### Why the trust model failed

| Control the model relies on | Why it did not help here | Tag |
|---|---|---|
| **Signed schedules and configuration.** Yodeck says players refuse anything not generated for that device. | Signing protects transit. It gives almost no protection when the signing backend itself is compromised. | PUBLISHED [S21] (unverified); assessment, high confidence |
| **Browser sandbox.** SignageList reported that Yodeck described the code as confined to the browser with no LAN reach. No Yodeck text says this. | Yodeck's docs give HTML Apps **filesystem and GPIO access** and **unrestricted cross-origin requests**, plus a local HTTP API on `localhost:9999` that will make arbitrary web requests for an app. | PUBLISHED [S8][S17][S18] |
| **Electron's defaults** (the Windows player is an Electron app). | Electron's own documentation says it is not a web browser and is not meant for arbitrary untrusted content. Isolation holds only if secure defaults stay on and no privileged bridge is exposed. | PUBLISHED [S24][S59] |
| **ISO 27001 certification.** | Yodeck management told the trade press that nobody can be fully prepared. Certification did not answer the questions this incident raises. | PUBLISHED [S9] (unverified) |

Even a perfect renderer sandbox leaves the player's **full network position** in place. Mining and HTTP floods need nothing more. "Contained in the browser" and "harmless to the network" are different claims.

### The multi-platform wave

| Platform | What was reported | Tag |
|---|---|---|
| **Yodeck** | Cloud breach, widget pushed to players, login-page script altered. | PUBLISHED [S1][S5] |
| **Six CMS platforms, one actor** | invidis's update of 22 Dec (05:00 CET), citing Yodeck analysis that includes the crypto wallet, reports that one actor infiltrated at least six CMS platforms, including **Ez Ad TV** and **NoviSign**. The first was compromised on **Dec 16**, the rest on Dec 19-21. | PUBLISHED (single source; unverified beyond the article) [S10] |
| **Ez Ad TV** | No own statement found. Independently, `ez.pwnd[.]click` served a page titled after Ez Ad TV from Dec 21. | NOVEL; fits [S10] |
| **NoviSign** | Own status page: services suspended 09:02-20:07 UTC Dec 21, players restored to original content, customers warned not to enter credentials on any unexpected login page; Studio access restored 11:49 UTC Dec 22 with advice to reset passwords and enable 2FA. The word "attack" comes only through the trade press. | PUBLISHED [S16]; attack (single source) [S10] |
| **Screenly** | From about 06:00 UTC Dec 21: API probes with injected payloads, then a payload uploaded to its support system and a support ticket pointing staff at a bespoke SVG built to take staff tokens. Screenly's CEO says it did not run and staff tokens were revoked within 30 minutes. | PUBLISHED (single source) [S11] |

**Assessment.** It is likely that one actor targeted several signage platforms. Confidence is moderate: the six-platform report is single-source, but this research's infrastructure observation fits it independently. A link to the Screenly probes is a roughly even chance. Confidence is low. **Attribution to any person or group is not supported.**

### Monetisation: mining is small, flood capacity is the asset

| Revenue line | Estimate | Basis |
|---|---|---|
| Monero mining | About **US$4 to US$130 a day per 10,000 players**; likely under US$35 | Network figures of 2026-10-19 and public Wasm RandomX benchmarks; full throttle assumed [S64][S65][S66] |
| Bitcoin SHA-256d "lottery" module | Expected value near zero (about 1 in 35 million chance of a block a day for 10,000 players) | LuckyHash's own hashrate range (unverified); illustrative network rate [S29] |
| Layer-7 flood capacity | Not priced. Illustration: 10,000 players at 100 requests/s each is 1 million requests/s, about four times the 200,000-250,000 requests/s baseline a Layer-7 panel on the block list advertises for itself | [S35]; operator's own claims |

**Assessment.** Mining revenue was very likely below US$150 a day per 10,000 affected players and likely below US$35. Confidence is moderate on the order of magnitude and low on any single number. The flood capacity was likely worth more than the mining. Confidence is low. The combination "miner + dstat measurement + flood host" likely points to an operator from the DDoS-for-hire scene testing a new capacity source. Confidence is low. Attribution not supported.

Why a signage fleet suits a browser flood: the technique is old (China's "Great Cannon" and an ad-network flood peaking at 275,000 requests/s in 2015; hacked sites flooding Ukrainian targets in 2022) [S38][S40][S41] (unverified). CORS does not stop the request from leaving the browser [S42] (unverified). And the usual weakness, visitors leaving the page, does not apply to a screen that shows the page all day. Assessment.

### Precedents

Background cases; not re-checked by the verifier (unverified).

| Year | Case | Lesson | Tag |
|---|---|---|---|
| 2018 | **Browsealoud**: an accessibility script altered to load a miner on 4,275 sites, including government sites | One third-party script change reaches every customer | CORROBORATED in notes [S43] |
| 2018 | **ADB.Miner** worm mining Monero on Android TVs and TV boxes | Screens are compute | CORROBORATED in notes [S68] |
| 2021 | **Kaseya VSA**: the product's normal "push to agents" function delivered ransomware | A management channel is a pre-built deployment system for whoever controls the server | CORROBORATED in notes [S46] |
| 2024 | **Polyfill.io**, **Cyberhaven** extension | Remote script and auto-update are delegated code execution | PUBLISHED [S49][S50] |
| 2025 | **Samsung MagicINFO** servers exploited into a botnet | Signage as botnet capacity, not defacement | CORROBORATED in notes [S45] |
| 2025 | **karma.js** from the same mining service injected into 3,500+ websites | Same library, same proxy family | PUBLISHED, verified [S28] |

The Yodeck case sits closest to **Kaseya**: the attacker did not trojanise the player binary; the product's ordinary content channel was the deployment mechanism.

### How Yodeck's disclosure widened (about 26 hours)

| Time (UTC) | What Yodeck said about data | Tag |
|---|---|---|
| Dec 20 14:42 | Account content and data **may** have been accessed. Financial information not affected. | PUBLISHED [S1] |
| Dec 20 19:14 (email 1) | Same, plus: uploaded media may be exposed; change Wi-Fi passwords, proxy credentials and network certificates set on players once service returns. | PUBLISHED [S4] |
| Dec 21 12:32 | **Confirmed**: names, emails, phone numbers, billing and shipping addresses, device location details. Payment details not included. | PUBLISHED [S1] |
| Dec 21 17:05 (Incident Report) | Adds last IP and device details; **potentially** schedules, app and widget configuration with dashboard or feed URLs, third-party connections, device credentials. Salted **password hashes may have been copied**. A **login-page script was altered**. Look for account users at `euploading[.]com`. | PUBLISHED [S5] |

Two points for vendor-risk teams:

- The first wording excluded all financial information. The later wording excludes only payment card numbers; billing addresses were accessed. PUBLISHED [S1][S5].
- Yodeck's own texts call the code "a malicious widget", "an unauthorised App" and "malware". They never use the words mining, cryptocurrency, botnet or DDoS. The mining, botnet and "could not reach the LAN" wording comes from **SignageList**; the flooding is also described by customers, and Screenly's CEO spoke of miners and DDoS hosts. Yodeck's own Incident Report says it found no evidence of LAN connections but **cannot rule them out**, because players keep no network history. PUBLISHED, confirmed by the verifier [S1][S4][S5][S6][S8][S11].

### Implications for CISOs and vendor-risk programmes

- **Inventory signage and kiosk SaaS as software suppliers**, not as facilities equipment. NCSC's supply-chain principles treat supplier assurance as a continuing process. [S55]
- **Ask the questions this incident makes concrete.** Is file conversion isolated from the control plane and from cloud credentials? Who can sign schedules and packages, and where are the keys? Can a customer require approval before new app code reaches its screens? How fast does the vendor patch its converter libraries? [S56][S57]
- **Count what lives in the signage account.** Dashboard URLs with embedded tokens, feed credentials and HTML apps with API keys turn a signage breach into a breach of the services behind them. PUBLISHED [S4].
- **Plan for the vendor being slow.** The first network-blocking advice came about 39 hours after the schedule time, and about 30 hours after a customer had posted the same two indicators publicly. Arithmetic on [S1][S6].

### Outlook

- Further attempts against signage and kiosk vendors in Q1 2027 are **likely**. Confidence is moderate: one actor is reported across six platforms, and new attacker hosting appeared on Dec 21-22.
- Reuse of the hijacked-screen model by other DDoS-for-hire operators is a **roughly even chance** within six months. Confidence is low.
- Regulatory follow-up in the EU is **likely**: Yodeck says it notified authorities under NIS2 and CRA/ENISA. Confidence is low; no authority has published anything. PUBLISHED (vendor claim) [S9].

---

## 3. Operational intelligence

### Attack lifecycle

```mermaid
flowchart TD
    P0["CAMPAIGN START - Dec 16<br/>First CMS platform compromised<br/>per the trade press, single source"]
    P1["PREP - 2026-11-15<br/>Attacker domain pwnd[.]click registered<br/>Cloudflare certificates next morning"]
    P2["INITIAL ACCESS - Yodeck Incident Report<br/>File-conversion component accessed<br/>crafted upload per management, then main platform"]
    P3["SECOND SURFACE<br/>Script on the Yodeck login page altered<br/>to target session cookies"]
    P4["DELIVERY - 2026-12-19 21:23:48 UTC<br/>Malicious widget scheduled<br/>widgets/pentestminer/20261219_v2/widget.zip"]
    P5["EXECUTION - about 22:00 UTC<br/>Players load the widget in their web viewer"]
    P6["MINING<br/>Crypto Webminer library<br/>WebSocket pool sockets on TCP 10007 and 10008"]
    P7["FLOOD - about 02:00 UTC Dec 20<br/>Players flood ddos.pwnd[.]click<br/>and dstat measurement endpoints"]
    P8["CONTROL PAGE<br/>ddos.pwnd[.]click titled Yodeck Fleet DDoS Control<br/>seen 03:28 to 21:47 UTC Dec 20"]
    P9["VENDOR CONTAINMENT<br/>Updates disabled 01:13 UTC Dec 20<br/>vulnerability patched about 09:00 to 10:10 UTC<br/>players recovered from 18:51 UTC"]
    P10["NEW HOST - Dec 21 and 22<br/>ez.pwnd[.]click page aimed at Ez Ad TV<br/>ddos.pwnd[.]click moves to the same VPS"]
    P1 --> P2
    P0 --> P2
    P2 --> P3
    P2 --> P4
    P4 --> P5
    P5 --> P6
    P5 --> P7
    P7 --> P8
    P6 --> P9
    P8 --> P9
    P9 --> P10
```

Notes on the phases: the Cloudflare-pattern certificates came 9 h 48 min after registration, and two subdomains appeared in sandbox reports on 2026-11-17 (NOVEL, verified [S60][S61]). "AI-facilitated" is the trade press's heading and paraphrase of Yodeck's view, not a vendor quote [S9]. Yodeck said it had patched the vulnerability about an hour before a reply posted 10:07-11:07 UTC on Dec 20 [S6]. From Dec 22 `ddos.pwnd[.]click` shares a certificate and a VPS with `ez.pwnd[.]click`; its origin during the flood is still unknown (NOVEL, verified).

### Key events (UTC)

```mermaid
timeline
    title Yodeck signage breach - key events in UTC
    section Preparation
        2026-11-15 : Attacker domain registered
        2026-11-17 : Attacker subdomains seen in sandbox reports
        Dec 16 : First CMS platform compromised per trade press
        Dec 19 0207 : Last database backup later used for the restore
    section Push and abuse
        Dec 19 2123 : Malicious widget scheduled to players
        Dec 19 2200 : Players start pool traffic on TCP 10007
        Dec 20 0113 : First Yodeck status post and content updates disabled
        Dec 20 0200 : Players start flooding the attacker flood host
        Dec 20 0328 : Flood host shows the DDoS control page title
        Dec 20 0805 : Yodeck first calls it a security incident
    section Disclosure
        Dec 20 1442 : Yodeck names a breach of its cloud
        Dec 20 1914 : First customer email sent
        Dec 21 0543 : Attacker subdomain aimed at a second signage product gets a certificate
        Dec 21 0600 : Screenly reports API probes
        Dec 21 0902 : NoviSign suspends services
        Dec 21 1232 : First confirmed data categories and indicators
        Dec 21 1705 : Incident Report email with login-page tampering
        Dec 21 2123 : Block list of 20 domains and 2 IPs
        Dec 22 0148 : Dashboard back online
        Dec 22 0626 : Flood host moves to the same VPS
```

Timing facts (arithmetic on [S1] and the NOVEL schedule time):

- First Yodeck public action: about **3 h 50 min** after the schedule time.
- First "security incident" wording: about **10 h 40 min** after it.
- Dashboard down for about **48.5 hours**. The 24-hour estimate given on Dec 20 was missed by about 11 hours.
- Yodeck dates detection to Dec 20 and says it detected the issue quickly. Its first post cites incoming customer reports. Yodeck likely learned of the problem from customers. Confidence is moderate. PUBLISHED [S1][S5].

### Infrastructure cluster map

```mermaid
graph LR
    PL["Yodeck player running the widget"]
    subgraph CB["Cluster B - attacker"]
        B1["pwnd[.]click<br/>registered 2026-11-15"]
        B2["ddos.pwnd[.]click<br/>Yodeck Fleet DDoS Control"]
        B3["m.pwnd[.]click"]
        B4["ez.pwnd[.]click<br/>page aimed at Ez Ad TV"]
        B5["130.12.181[.]214<br/>VPS, not Cloudflare"]
        B6["w.pwnd[.]click - candidate"]
    end
    subgraph CA["Cluster A - public Crypto Webminer service"]
        A1["202.61.204[.]169<br/>PTR mail.crypto-webminer[.]com"]
        A2["89.58.15[.]35"]
        A3["lokilokione / two / three / four [.]de<br/>pool proxies"]
        A4["crypto-webminer[.]com and 9 loader domains"]
    end
    subgraph CC["Cluster C - public DDoS measurement"]
        C1["dstat.countbot[.]uk"]
        C2["dstat[.]st"]
        C3["l7srv[.]su"]
    end
    subgraph CU["Unclustered"]
        U1["upcheck[.]cloud"]
        U2["babykazi[.]space"]
    end
    B1 -->|"same registrable domain"| B2
    B1 -->|"same registrable domain"| B3
    B1 -->|"same registrable domain"| B4
    B1 -->|"same registrable domain"| B6
    B4 -->|"A record from Dec 21"| B5
    B2 -->|"A record and shared certificate from Dec 22"| B5
    A3 -->|"same IP, shared 9-name certificate"| A1
    A4 -->|"same IP, PTR, nameservers"| A1
    A3 -->|"second A record of lokilokitwo"| A2
    PL -.->|"WebSocket pool sockets TCP 10007 and 10008"| A1
    PL -.->|"HTTP flood"| B2
    PL -.->|"measurement flood - assessed"| C1
    PL -.->|"listed by Yodeck - role unknown"| CU
```

Solid lines are **infrastructure links**. Dotted lines are **payload behaviour**. No infrastructure evidence joins A to B, B to C, or A to C. The only overlap among B, C and the unclustered names is Cloudflare, which is **not** a link. NOVEL.

| Cluster | What joins it | Tag |
|---|---|---|
| **A** | Every name resolved to 202.61.204[.]169 at certificate issuance; PTR `mail.crypto-webminer[.]com`; one nine-name Let's Encrypt certificate whose key is reused by later lokiloki certificates; common nameservers. 89.58.15[.]35 joins only through a second A record. Both IPs also appear in a 2022 vendor report on the same service. | CORROBORATED, verified [S27][S61][S63] |
| **B** | One registrable domain. `ddos.` is tied to Yodeck by page title. From Dec 22 `ddos.` and `ez.` share a certificate and a VPS. | NOVEL, verified [S60][S61][S62] |
| **C** | Function only: a dstat directory lists one host; the others describe themselves as dstat and stresser services. Registered in 2025, more than a year before the breach. | NOVEL; descriptions verified [S36] |
| **U** | No link to A or B. Registered 2026-08 and 2026-09. | NOVEL |

### ATT&CK mapping

Only technique IDs confirmed on attack.mitre.org during this research are used; all were re-checked by the verifier [S58].

| Technique | Tactic | Behaviour | Basis |
|---|---|---|---|
| **T1190** Exploit Public-Facing Application | Initial Access | File-conversion component reached with a crafted upload | PUBLISHED [S5][S9] |
| **T1195.002** Compromise Software Supply Chain | Initial Access (customer side) | Widget pushed through the vendor's content channel | PUBLISHED [S1] |
| **T1059.007** JavaScript | Execution | Payload runs as JavaScript in the player's web viewer | NOVEL; [S19] |
| **T1584.005** Compromise Infrastructure: Botnet | Resource Development | Players used as a flooding fleet | Customers and SignageList [S6][S8], not Yodeck |
| **T1496.001** Compute Hijacking | Impact | Browser mining on players | NOVEL + customers [S6] |
| **T1496.002** Bandwidth Hijacking | Impact (player owner) | Player bandwidth used to flood third parties | PUBLISHED [S6] |
| **T1499** Endpoint Denial of Service (.002 Service Exhaustion or .003 Application Exhaustion Flood) | Impact (flooded party) | HTTP request flood on the attacker host and dstat endpoints. The exact sub-technique is not settled. | PUBLISHED [S3][S6] |
| **T1071.001** Web Protocols | Command and Control | WebSocket traffic to the pool proxies | NOVEL |
| **T1571** Non-Standard Port | Command and Control | Ports 10006-10008 | NOVEL |

T1071.001 and T1571 describe **mining-pool traffic** if K2 holds. The attacker's real command channel is still unknown. T1498.001 was dropped: it describes volumetric network floods, and an HTTP request flood fits T1499 better. The login-page script tampering is not mapped: no technique ID for it was confirmed in this research.

### Vendor statements versus observations

| Topic | Vendor statement | Observation | Tag |
|---|---|---|---|
| Detection | Detected "quickly"; detection dated Dec 20 | First status post cites customer reports; customers saw effects from about 22:00 UTC Dec 19 | PUBLISHED, conflict [S1][S5][S6][S15] |
| Behaviour | "A malicious widget", "an unauthorised App", "malware" | Mining and flooding described by customers and SignageList; mining library recovered | PUBLISHED [S1][S5][S6][S8]; NOVEL |
| Containment | Content updates disabled 01:13 UTC Dec 20 | Flood began about 02:00 UTC; a second customer's player still reached the pool at 09:50 UTC | PUBLISHED, conflict (single source) [S1][S6] |
| LAN reach | Incident Report: no evidence of LAN connections, but cannot be ruled out | Yodeck docs give HTML Apps cross-origin requests and a local request proxy | PUBLISHED [S5][S17][S18] |
| Recovery | "Players recovery completed" at 21:00 UTC Dec 20 | Walked back at 04:37 UTC Dec 21; some players still blank at 01:48 UTC Dec 22 | PUBLISHED [S1] |
| Indicators | Block list of 20 domains and 2 IPs used by the malware (no ports in the post; ports 10007 and 10008 are in the Incident Report) | Both IPs and 14 domains are the public mining service; the mining set mirrors a public filter list almost one for one | PUBLISHED [S3][S5]; NOVEL [S34] |
| Actor | Actor "identified", not an organised group | No name, evidence or third-party confirmation | PUBLISHED (single source) [S9]; attribution not supported |

**Assessment on the block list.** It is likely that part of the mining-domain set was copied from a public filter list or from the service's known domain family, not from observed player traffic. Confidence is low to moderate. Do not read every listed domain as "contacted by players".

---

## 4. Tactical intelligence

### 4.1 Delivery artifacts

All rows are **NOVEL**, recovered from one affected Yodeck customer's player memory. The package itself was not recovered: the vendor locked the bucket object (HTTP 403). No attempt was made to get past that block.

| Artifact | Value |
|---|---|
| Bucket host | `dsbackend[.]s3[.]amazonaws[.]com` (the host is in Yodeck's public firewall doc; the key layout is not) [S20] |
| Widget path | `widgets/pentestminer/20261219_v2/widget.zip` |
| Widget IDs | `888888881`, `888888882` |
| Playlist ID | `888888882` |
| Show ID | `888888882` |
| Schedule time | `2026-12-19T21:23:48Z` |
| Widget settings fields | `worker_id`, `auto_zoom_enable`, `enable_chromium`, `is_appstrata`, `zoom_factor` |

- `worker_id` fits a mining worker name. The meaning of the other fields is not documented publicly. Not confirmed.
- The repeated-digit IDs stand out from normal content IDs. Assessment only.
- A second customer logged a **1.25 MB** download from the bucket 19 seconds before the first pool contact. PUBLISHED (single source) [S6]. What that object was is not established (see the [retraction log](#9-retraction-log)).

### 4.2 Miner library teardown

Two libraries were recovered on 2026-12-22 from block-list hosts. They are the service's library **as served on that date**. They are **not proven identical** to what ran on players. The verifier independently re-ran the decoders and reproduced every layer hash.

| File | Source host | Size | SHA-256 |
|---|---|---|---|
| karma.js | thelifewillbefine[.]de | 1,585,254 | `b2f43b3ff9322af4fa92ba52fa3891334e5ee090fe131956236703f1639f7398` |
| perfektweb.js | ethereum-pocket[.]com | 1,608,300 | `69287c131ea34fe9b5c7049f6a9656734e4b837c1359efe3d57b672e53407b79` |

**Layers.** Each file has three code layers plus short clear-text glue. All string tables were decoded statically by re-implementing the decoders in Python. NOVEL.

| Layer | Obfuscation | Contents |
|---|---|---|
| L0 outer | obfuscator.io "high": RC4-encoded string array, control-flow flattening, dead code | Public API, pool WebSocket client, cross-tab election, Google Analytics, `TabKeepalive` |
| Glue | none | Builds a Blob-URL Web Worker from the L1 function |
| L1 worker | obfuscator.io "low", no RC4 | Two Emscripten module factories (`CRXY`, `LetsGo`), two base64 wasm blobs, the mining loop |
| L2 core | "low" preset; **byte-identical** in both files | **CrySpeed**: a WebGPU SHA-256d stratum miner with inline WGSL shader |

**Three pool endpoints, not one.** NOVEL, verified by an independent RC4 re-implementation.

| Endpoint | Library | Protocol |
|---|---|---|
| `wss://lokilokitwo[.]de:10006` | karma.js only | custom JSON (`identifier` field) |
| `wss://lokilokithree[.]de:10007` | perfektweb.js only | custom JSON |
| `wss://lokilokione[.]de:10008` | both (CrySpeed core) | Stratum v1 JSON lines over WebSocket |

**Why players likely ran perfektweb.js.** Yodeck's Incident Report names TCP **10007 and 10008**. Those are exactly perfektweb's two endpoints. karma.js would have used 10006, which Yodeck does not list. `lokilokithree[.]de` resolved to 202.61.204[.]169 hours before the incident. Likely. Confidence is moderate: no packet content was available, and the DNS evidence ends at 05:25 UTC on Dec 19. NOVEL + CORROBORATED.

**The "once a minute" rhythm is unexplained.** The library reconnects every 10 s × attempts (L0) or 5 s (L2). It has no keepalive and no 60-second timer. The rhythm is unlikely to be a client-side beacon timer of this code. Confidence is low to moderate. Proxy disconnects, a wrapper timer or log aggregation could explain it.

**CrySpeed WebGPU miner and LuckyHash lineage.**

- `window.CryConfig` is hard-set to proxy `wss://lokilokione[.]de:10008`, address `x`, worker `x`, autostart after **500 ms**. On any WebGPU-capable browser, loading either library starts a SHA-256d (Bitcoin-header) miner with login `x.x`, without any API call. NOVEL, verified.
- The SHA-256 path has no CPU fallback; the code says CPU mode was removed. NOVEL.
- The embed's own default worker name is `CRY`. `luckyhash01` appears as a fallback in one code path only. That string, the `lh_` prefix, matching workgroup and batch defaults, the share-difficulty floor of 100 and a comment about testing against a live ckpool fork all match the open-source **LuckyHash** WebGPU Bitcoin miner (repository created 2026-08-10). CrySpeed is likely adapted LuckyHash code. Confidence is moderate: the matches are string- and design-level; no line-by-line diff was done. PUBLISHED [S29] + NOVEL.
- The service's own pages do not mention WebGPU, SHA-256 or CrySpeed. The module was likely added in late 2026. Confidence is low to moderate. EXCLUDED for the pages read [S30].
- Whether Yodeck players expose WebGPU is not known.

**`TabKeepalive` anti-throttling.** NOVEL, verified.

- Replaces `addEventListener` so `visibilitychange`, `pagehide` and `freeze` listeners are silently dropped.
- Forces `document.hidden` to false and `visibilityState` to "visible"; makes `document.hasFocus()` return true.
- Plays a **17.4 kHz tone at gain 0.012** through `AudioContext` so the browser treats the tab as active. Re-armed on the first user input if autoplay is blocked.
- Inside a player this changes global page behaviour and could interfere with the player's own page-lifecycle logic. Roughly even chance of visible side effects. Confidence is low.

**Telemetry.** A Google Analytics pageview to property `UA-39296755-10` (also on the service's own site), and the embedding page's URL sent to the proxy in the `mydomain` handshake field. NOVEL + PUBLISHED, verified [S30].

**Agent and fingerprint strings.** Stratum agent `CryptoWebminer/1.0`; labels "Karma Script 20-10-26" and "Perfekt Script 20-10-26"; handshake `"version":14,"intversion":1337`; German log strings. The German strings make a German-speaking developer of the **public service** likely. Confidence is low. This says nothing about the Yodeck attacker. Attribution not supported.

**WebAssembly modules.** NOVEL; hashes independently reproduced by the verifier.

| Module | Size | SHA-256 | Contents |
|---|---|---|---|
| wasm0 | 267,770 | `ad72867043cd0dbf06a406687c9f7e731f22f17061774af43e88db5b31d55622` | RandomX, light mode, with a run-time **WebAssembly JIT** |
| wasm1 | 756,498 | `ddec07f4051e6b74c6c7c4bfb068f30be0bb1b6e39fb3b31ca6edcbd2377c79e` | Multi-algorithm CPU hasher: Cryptonight family, Chukwa, GhostRider, Flex, MinotaurX, x16rt, Allium, CPUpower |
| nested helper (inside wasm0 data) | 4,259 | `f008ab5ef9086ceb402a3f61e95ca0cc82c38a2c63bd4cadc0dfba2cb95f3059` | SIMD AES routine for RandomX; producers "Debian clang 19.1.7" |

- A third `AGFzbQ` base64 match is **not** a module. It is the JIT's 16-byte module-header constant inside RandomX code. NOVEL, verified.
- Light-mode RandomX needs roughly 256 MiB per worker by design, with one worker per logical CPU by default. That is a heavy memory load on a signage player. Likely. Confidence is moderate (not measured).

**What the library does NOT contain.** NOVEL; re-checked by the verifier with an independent API scan of every decoded layer.

| Capability | Present? |
|---|---|
| DDoS / flood loop, target list (`new Image`, `sendBeacon`, request timers) | **No** |
| Remote command execution (`eval`, `new Function`, `importScripts`) | **No** |
| Data theft (cookies, session storage, IndexedDB, page forms) | **No** |
| Persistence (service worker, cookies, IndexedDB) | **No** (one localStorage key, `lh_engine_pref`) |
| Wallet or fee address | **No** (the wallet is passed in by the embedding page) |
| Anti-debug traps | **No** (obfuscation only) |

**Conclusion.** The flood traffic toward `ddos.pwnd[.]click` almost certainly came from separate attacker code: the unrecovered widget wrapper or another script. Confidence is high for the build analysed. **This is not a teardown of the full breach payload.**

### 4.3 Network behaviour defenders will see

| Signal | Detail | Tag |
|---|---|---|
| DNS / SNI | `lokilokithree[.]de` and `lokilokione[.]de` (perfektweb path); `lokilokitwo[.]de` if karma.js was used | NOVEL |
| TCP | 202.61.204[.]169 on **10007** (pool) and **10008** (CrySpeed); 89.58.15[.]35 or 202.61.204[.]169 on 10006 (karma path) | NOVEL + PUBLISHED [S5] |
| TLS | All pool traffic is `wss`. Without TLS inspection only name, IP and port are visible. | NOVEL |
| First frames (with TLS inspection) | On 10006/10007: `{"identifier":"handshake","pool":"…`. On 10008: `mining.subscribe` with `CryptoWebminer/1.0`. | NOVEL |
| Analytics | A request to `google-analytics[.]com/analytics.js` from a player | NOVEL |
| Flood | High-rate HTTPS to `ddos.pwnd[.]click` and dstat hosts from about 02:00 UTC Dec 20. Requests carry the player's Origin or Referer. | PUBLISHED [S6]; assessment |
| Attacker host now | `ddos.pwnd[.]click` and `ez.pwnd[.]click` on 130.12.181[.]214 from Dec 22, outside Cloudflare | NOVEL, verified |
| Host | Sustained CPU (RandomX), possible GPU compute (CrySpeed), a constant 17.4 kHz audio stream, a `BroadcastChannel` named `channel`, Blob-URL workers | NOVEL (from code; not observed live) |
| Local proxy | On players that expose Yodeck's `localhost:9999` API, an app can make the **player process** send requests. Egress may not come from the browser process. | PUBLISHED [S18]; assessment |

### 4.4 Indicators by cluster

Machine-readable versions: [`iocs/iocs.csv`](iocs/iocs.csv), [`iocs/domains.txt`](iocs/domains.txt), [`iocs/ips.txt`](iocs/ips.txt).

**Cluster B — attacker-controlled**

| Indicator | Role | Confidence | Tag |
|---|---|---|---|
| `pwnd[.]click` | Apex; registered 2026-11-15 | High | PUBLISHED [S3] |
| `ddos.pwnd[.]click` | Flood target and control page; on 130.12.181[.]214 from Dec 22 | High | PUBLISHED [S3]; page title and re-hosting NOVEL |
| `m.pwnd[.]click` | Role unknown; sandbox report 2026-11-17 | Moderate | PUBLISHED (unverified) |
| `ez.pwnd[.]click` | Page titled after Ez Ad TV, a platform the trade press lists among those infiltrated [S10]; own certificate 2026-12-21 05:43:30Z | Moderate | NOVEL, verified |
| `130.12.181[.]214` | VPS outside Cloudflare (AS197769); hosts `ez.` from Dec 21 and `ddos.` from Dec 22 | Moderate | NOVEL, verified |
| `w.pwnd[.]click` | Sandbox report 2026-11-17 03:22 UTC, classed clean; role unknown | Low - candidate | NOVEL, verified |
| Page title `PWND By Seek` | Apex page title on 2026-12-20. Self-applied label; attribution not supported. | — | NOVEL [S62] |
| Page title `Yodeck Fleet DDoS Control` | `ddos.` page title, 2026-12-20 03:28-21:47 UTC | High | NOVEL, verified [S62] |
| SHA-256 `5ef0250a968f6cbc473bdf03d5cc9af01181665a242a19d0b03ab02407c6f057` | Stored HTML of the control page (about 30 KB; body not read) | Moderate | NOVEL [S62] |

**Cluster A — public mining service (not attacker-owned)**

| Indicator | Role | Tag |
|---|---|---|
| `202.61.204[.]169` | Main server; netcup AS197540; PTR `mail.crypto-webminer[.]com` | CORROBORATED, three sources [S27][S63] |
| `89.58.15[.]35` | Second A record of `lokilokitwo[.]de` | CORROBORATED [S27] |
| `lokilokione[.]de`, `lokilokitwo[.]de`, `lokilokithree[.]de`, `lokilokifour[.]de` | WebSocket pool proxies (DENIC last-changed dates in 2024) | NOVEL |
| `thelifewillbefine[.]de`, `ethereum-pocket[.]com` | Library hosts | NOVEL |
| `crypto-webminer[.]com`, `easyhash[.]de`, `dontbeevils[.]de`, `donttbeevils[.]de`, `evilsbedont[.]de`, `trustiseverything[.]de`, `trusteverything[.]de`, `trustaproiam[.]de` | Service site and loader domains (2017-2023) | CORROBORATED [S34] |
| `UA-39296755-10` | Operator analytics property (pivot, not a block indicator) | CORROBORATED |

**Cluster C — public DDoS measurement and load-test services (not attacker-owned)**

| Indicator | Role | Tag |
|---|---|---|
| `dstat.countbot[.]uk` | Layer-7 request-count dstat endpoint | PUBLISHED, verified [S36] |
| `dstat[.]st` | Layer-4 / Layer-7 dstat site | PUBLISHED, verified [S35] |
| `l7srv[.]su` | Layer-7 load-test (stresser) panel; role in the incident not established | PUBLISHED, verified |

**Unclustered**

| Indicator | Note | Tag |
|---|---|---|
| `upcheck[.]cloud` | Generic CDN marketing page with dead links; registered 2026-08-06 | NOVEL |
| `babykazi[.]space` | Content behind a Cloudflare block page; registered 2026-09-22 | NOVEL |
| `euploading[.]com` | E-mail domain Yodeck told customers to look for among account users | PUBLISHED [S5] |

**Excluded**

| Item | Why | Tag |
|---|---|---|
| SHA-256 `b843122a356925cd98c895785d21a3f929c18625f1666cb24faf92cce6283052` (`yodeck-player-2.224.4-x64.exe`) | Validly signed by Flipnode LLC; PE digest matches. The 9/10 sandbox score comes from installer and service behaviour. Very likely a false positive. Confidence is moderate. | EXCLUDED, verified [S59] |
| Cloudflare edge IPs in front of `pwnd[.]click` until Dec 21 | Shared by unrelated sites | EXCLUDED |
| Shared protection and CDN IPs for Cluster C | Carry hundreds of unrelated domains | EXCLUDED |

---

## 5. Defender guidance

Options and priorities, not orders. Recommendations cite recognised guidance where the research found it; those guidance documents were not re-fetched by the verifier. Adapt to your environment.

### 5a. If you run Yodeck players

**Immediate (first 24 hours)**

| Priority | Option | Why | Source |
|---|---|---|---|
| 1 | Block [`iocs/domains.txt`](iocs/domains.txt) at DNS and web proxy, **including all subdomains of `pwnd[.]click`**. Block [`iocs/ips.txt`](iocs/ips.txt) at the firewall. | Stops the miner and the flood if any player is still running the widget; covers the attacker's new VPS | Yodeck block list [S3]; NOVEL |
| 2 | Pull player egress logs from **2026-12-19 00:00 UTC** onward and run queries Q1-Q10. | Yodeck asked for log review from Dec 19. Confirms which players ran the code. | [S5] |
| 3 | Move players to an isolated network segment with no route to internal web interfaces. | Yodeck says LAN access cannot be ruled out. | [S5][S51] |
| 4 | Rotate every **third-party credential** stored in the Yodeck account: tokens, API keys, service accounts, dashboard and embed URLs, credentials inside HTML apps. Remove Yodeck's grants in Google account permissions and Microsoft Entra enterprise apps where used. | Yodeck's own advice from Dec 20 | [S1][S4] |
| 5 | Check account users for any address at `euploading[.]com` and remove unknown users. | Yodeck's Incident Report | [S5] |
| 6 | Do not upload confidential content or connect third-party services until Yodeck gives a green light. | Yodeck's status of Dec 22 | [S1] |

**Short term (7 days)**

| Option | Why | Source |
|---|---|---|
| Reset the Yodeck password, re-pair the authenticator app, create new API keys, update SSO settings. Change any reused Yodeck password elsewhere. | Salted password hashes may have been copied; all sessions were revoked. | [S4][S5] |
| Change **Wi-Fi passwords, proxy credentials and network certificates set on players**, after service returns. Consider a dedicated SSID for screens so a Wi-Fi rotation does not touch other devices. | Yodeck lists player network credentials as potentially exposed. | [S4][S5] |
| **Re-register (re-pair) players** and, for Raspberry Pi players, consider a reflash from a known-good image. | Yodeck did not instruct this. It gives a clean trust anchor and clears any per-app data kept on the player. | Assessment; [S18] |
| Review the documented **player HTTP API on `localhost:9999`**. Its `/request` endpoint makes HTTP requests on an app's behalf; `/storage/` keeps per-app data across reboots; `/device` returns player name and coordinates. | A malicious app could use the player process, not only the browser, to send traffic and keep state. Check egress from the player process too. | [S18] |
| Check your own **data-protection reporting duties**. | Yodeck says customers may have their own duties. | [S5] |

**Longer term**

| Option | Why | Source |
|---|---|---|
| **Egress allow-list by host name** to the nine hosts in the vendor's firewall document (updated 2026-12-09): the seven `dsbackend` hosts (`hub.`, `repo.`, `assets.`, `packages.`, `widgets.`, optional `remote.` on 1194/TCP, and the S3 bucket host), plus `fonts.googleapis[.]com` and `fonts.gstatic[.]com` for Interactive Playlists. Add your own content hosts. Avoid allowing "all AWS S3 ranges" by IP. | Would not stop delivery from the vendor bucket, but very likely blocks pool, control and flood traffic. Confidence is moderate. | [S20][S52] |
| Disable the optional **support VPN (1194/TCP)** and **LAN SSH** on Pi players where not needed. | Standing third-party access paths. | [S22] (unverified); [S54] |
| Evaluate Yodeck's Enterprise **Security Lockdown** and storage encryption. | Marketed as disabling remote access services and preventing custom code injection. | [S21] (unverified) |
| Add the vendor-due-diligence questions in [section 2](#implications-for-cisos-and-vendor-risk-programmes) to your next renewal. | ISO 27001 alone did not answer them. | [S55][S56] |

### 5b. For any signage or kiosk fleet

| Control | What it gives you | Source |
|---|---|---|
| **Segmentation.** Put third-party-controlled devices on their own VLAN with no route to internal assets they do not need. | Removes reliance on the vendor's sandbox claims. | CISA IoT Acquisition Guidance [S51] |
| **Default-deny egress.** Allow only the vendor's documented hosts and your own content hosts; log denials. | Turns any new payload's network traffic into an alert. | CISA Enhanced Visibility and Hardening [S52] |
| **Constrained third-party access.** Technically enforced and auditable. | NCSC anti-pattern 5. | [S54] |
| **Non-admin kiosk accounts** on Windows players; application control where supported. | Least privilege limits what an escaped renderer could do. | CISA mitigation guidance [S46][S48] (unverified) |
| **EDR on players** where the OS supports it. | A browser miner shows up mainly in network and CPU signals, not file writes. Memory scanning with the YARA pack is possible on Windows players. | Assessment |
| **Alert on WebSocket traffic to unknown hosts**, especially on non-standard ports such as 10006-10008. | The library has no fallback host list; pool ports are distinctive. | NOVEL |
| **CPU and GPU utilisation baselines** per player model. Alert on sustained deviation. | RandomX workers on every core and WebGPU compute show up as load and heat. | Assessment |
| **Do not rely on filter lists alone.** The NoCoin list lacks `thelifewillbefine[.]de` and every lokiloki proxy. | A NoCoin-only defence would likely have missed this payload. Confidence is moderate. | [S34], verified |
| **Electron and Chromium player hygiene.** Keep context isolation, sandbox and Node-off defaults; minimal, validated IPC; current Electron. | Isolation is conditional on these settings. | Electron security docs [S24] |

### 5c. For SOC teams

| Asset | How to deploy | Notes |
|---|---|---|
| [`detections/kql/hunting_queries.kql`](detections/kql/hunting_queries.kql) | Run Q1-Q7 in Defender XDR Advanced Hunting. In Sentinel, replace `Timestamp` with `TimeGenerated`. Run Q8-Q10 in Sentinel. Save Q2, Q6 and Q7 as custom detections or analytics rules once tuned. | Q6 needs your own content hosts in `OwnContent`. |
| [`detections/suricata/yodeck_signage_breach.rules`](detections/suricata/yodeck_signage_breach.rules) | Add to your local rules file, run `suricata -T` to test the configuration, then reload. | SIDs 9310001-9310042. Cluster A rules fire on any cryptojacking with this service. |
| [`detections/yara/yodeck_signage_breach.yar`](detections/yara/yodeck_signage_breach.yar) | Scan player renderer memory, browser caches, proxy caches and file shares. Module-free; loads in limited YARA builds. | Rules 6 and 10 match documents that only list indicators. |
| [`iocs/`](iocs) | Load `domains.txt` and `ips.txt` into DNS filtering, proxy and firewall block lists. Use `iocs.csv` for TI platform import. | Do not block the vendor's own hosts. |

Triage order: **Cluster B** hit → treat as breach-related. **Cluster A** hit from a player → breach-related until shown otherwise. **Cluster A** hit from a laptop browser → most likely an ordinary cryptojacking website.

### 5d. For signage vendors

| Area | Option | Basis |
|---|---|---|
| **File-conversion sandboxing** | Run converters (ImageMagick, Ghostscript, LibreOffice, ExifTool, FFmpeg and the like) in isolated, credential-less workers with no route to the control plane or cloud metadata. Rebuild converter images on every upstream security release. | Several upload-to-code-execution bugs in these tools gained public exploits between 2026-11-21 and 2026-12-15 (for example CVE-2026-125396, CVE-2026-101892, CVE-2026-151084; NVD records verified). **No source links any CVE to Yodeck.** [S67] |
| **Content signing that survives backend compromise** | Separate the signing service from the content backend; require two-person approval for fleet-wide pushes; let customers require approval before new app code reaches their screens. | Signing gave almost no protection here because the signing backend was in scope. Assessment |
| **Admin-panel integrity monitoring** | File-integrity monitoring on login and dashboard assets; Content Security Policy and Subresource Integrity on third-party scripts. | Yodeck's login-page script was altered [S5]; NCSC's Browsealoud guidance [S43] |
| **App capability restrictions** | Per-app capability manifests; local request proxies and filesystem access off by default; Electron secure defaults. Consider server-side rendering for untrusted apps. | Yodeck docs [S17][S18]; Electron [S24]; Screenly renders some apps server-side and sends an image [S26] (unverified) |
| **Fast, indicator-rich notification** | Publish indicators, ports and time windows within hours. | CISA AA25-163A, a downstream-customer case [S48] (unverified) |

---

## 6. Detections

YARA results: compiled and run with **yara-python 4.5.4** (`python3 -I`) against `karma.js`, `perfektweb.js`, `wasm0.wasm` and `wasm1.wasm` only (as recovered 2026-12-22). KQL and Suricata were **reviewed for syntax by eye and not run against live data or a live engine**.

### YARA — [`detections/yara/yodeck_signage_breach.yar`](detections/yara/yodeck_signage_breach.yar)

| # | Rule | Detects | Hits in test set | False-positive notes |
|---|---|---|---|---|
| 1 | `YSB_Yodeck_PentestMiner_Widget_Delivery` | Widget path and content IDs (player memory, logs, caches) | None (expected: the strings exist only in player memory and logs) | None known |
| 2 | `YSB_CryptoWebminer_Loader_Library` | karma.js / perfektweb.js or a page that loads them | karma.js, perfektweb.js | Any website embedding this public miner |
| 3 | `YSB_CrySpeed_WebGPU_Miner_Core` | CrySpeed WebGPU SHA-256d core | karma.js, perfektweb.js | Possibly other LuckyHash-derived miners |
| 4 | `YSB_CryptoWebminer_Embedded_WASM` | Base64 slices of the two embedded wasm engines | karma.js, perfektweb.js | Exact build only |
| 5 | `YSB_RandomX_WASM_Module_Generic` | Any raw RandomX wasm module | wasm0.wasm | Any RandomX wasm build, including legitimate research |
| 6 | `YSB_Yodeck_Breach_Network_IOCs` | Block-list domains, IPs and the attacker VPS as strings | karma.js, perfektweb.js | Threat reports, this repository, cached status pages |
| 7 | `YSB_CWM_Loader_ClearGlue_And_Globals` | Plain-text glue and un-renamed globals | karma.js, perfektweb.js | Low |
| 8 | `YSB_CWM_Worker_RandomX_WasmJIT_Glue` | Worker-layer export names | karma.js, perfektweb.js | Low |
| 9 | `YSB_CrySpeed_Core_Raw_File_Strings` | CrySpeed strings in raw-file (escaped) form | karma.js, perfektweb.js | `$o1` is exact-build only |
| 10 | `YSB_CWM_Runtime_Memory_Strings` | Decoded / run-time strings (JSON frames, labels) | None (expected: RC4-encoded in raw files; for memory and decoded source) | The service's own integration page |
| 11 | `YSB_CWM_RandomX_Wasm_JIT_Module` | RandomX wasm with JIT header and nested AES helper | karma.js, perfektweb.js, wasm0.wasm | Low |
| 12 | `YSB_CWM_MultiAlgo_Wasm_Module` | The multi-algorithm wasm module | wasm1.wasm | Low |

**Coverage:** every rule except 1 and 10 hit at least one test file, as designed. Rules 1 and 10 target memory and decoded content that is not in the test set. Not tested against a clean corpus for false positives.

### KQL — [`detections/kql/hunting_queries.kql`](detections/kql/hunting_queries.kql)

| Query | Table | Detects | False-positive notes |
|---|---|---|---|
| Q1 | DeviceNetworkEvents | Any block-list domain, labelled by cluster | Researchers; ordinary cryptojacking sites (Cluster A) |
| Q2 | DeviceNetworkEvents | The two mining-service IPs, pool ports flagged | Other sites embedding the same miner |
| Q3 | DeviceNetworkEvents | The attacker VPS 130.12.181[.]214 and the `ez.` / `w.` subdomains | URL scanners; possible IP reassignment |
| Q4 | DeviceNetworkEvents | Any public host on TCP 10006-10008 | Medium: some apps use this range |
| Q5 | DeviceNetworkEvents | The widget path in `RemoteUrl` | None; weak because HTTPS hides paths |
| Q6 | DeviceNetworkEvents | Yodeck player process egress outside the vendor's nine-host allow-list | Your own scheduled content; tune `OwnContent` |
| Q7 | DeviceNetworkEvents | Flood volume per device per hour | Low |
| Q8 | DnsEvents | Block-list domains in DNS server logs | Same as Q1; misses DoH and external resolvers |
| Q9 | CommonSecurityLog | Hosts, IPs and pool ports in firewall/proxy logs | Port-only matches flagged separately |
| Q10 | CommonSecurityLog | Widget download and time to first pool connection | None known; needs TLS inspection |

### Suricata — [`detections/suricata/yodeck_signage_breach.rules`](detections/suricata/yodeck_signage_breach.rules)

| SIDs | Detects | Classtype | Notes |
|---|---|---|---|
| 9310001-9310002 | `pwnd[.]click` and all subdomains (DNS, TLS SNI) | trojan-activity | Strongest signal |
| 9310003 | Any traffic to the attacker VPS `130.12.181[.]214` | trojan-activity | Moderate confidence; hosts `ddos.` and `ez.` from Dec 21-22 |
| 9310004-9310031 | 14 mining-service domains (DNS, TLS SNI) | coin-mining | **Detect cryptojacking generally, not only this breach** |
| 9310032 | TCP 10006-10008 to the two mining-service IPs | coin-mining | Same caveat |
| 9310033-9310038 | dstat and load-test hosts (DNS, TLS SNI) | policy-violation | — |
| 9310039-9310042 | Unclustered block-list domains (DNS, TLS SNI) | bad-unknown | — |

---

## 7. Intelligence gaps and limits

- **The attacker's widget code was not recovered.** The package at `widgets/pentestminer/20261219_v2/widget.zip` was locked (HTTP 403) before collection. The flood logic, the wallet, the throttle setting and the real control channel are **unknown**. This report does **not** contain a full payload teardown. The trade press says Yodeck's own analysis includes the wallet; it has not been published.
- **The libraries analysed are as served on 2026-12-22.** They are not proven identical to what ran on players on Dec 19.
- **No packet capture.** The port-10007 reading (K2) rests on code, DNS and IP ownership, not on traffic content. DNS evidence for `lokilokithree[.]de` ends at 05:25 UTC on Dec 19.
- **The control page body was not read.** urlscan stores it, but reading it needs a login. No login was attempted.
- **The origin behind Cloudflare** for `pwnd[.]click` and for `ddos.pwnd[.]click` during the Dec 20 flood was not found. The Dec 22 move to 130.12.181[.]214 says nothing about earlier hosting.
- **Vendor emails** come from one third-party archive. The trade press repeats their content, which supports the copies.
- **The exploit behind the entry vector** is not public: no file type, converter product or CVE has been named.
- **"AI-facilitated"** is a trade-press heading and paraphrase. No evidence is public.
- **The six-platform report** rests on one trade-press update. Only NoviSign and Ez Ad TV are named here; the others have made no statement found by this research.
- **No affected count.** No count of customers, players or people whose data was taken.
- **Platform scope of Yodeck's docs.** The HTML App capability table and the player HTTP API page name no platform; the docs point to Raspberry Pi players for testing. Whether they apply to Windows, Android and webOS players is not established. Windows player Electron settings were not reviewed.
- **WebGPU on players** and the meaning of the widget settings fields are not established.
- **The live Reddit thread** could not be read with the permitted tools. Later comments were not read.
- **Mining estimates** use October 2026 network figures and benchmarks from other implementations and hardware.
- **The T1499 sub-technique** for the HTTP flood was not settled.
- **No regulator, CERT or data-protection authority** had published anything as of retrieval.
- **The verifier's limits:** two pages (the 2022 vendor report and the archived Reddit thread) were re-read from a cache made hours earlier, not live. crt.sh was unavailable. Background precedents and guidance documents were not re-fetched.

---

## 8. Null results

Null results are findings. All searches 2026-12-22 UTC.

| Searched | Where | Result |
|---|---|---|
| All block-list indicators | ThreatCluster `lookup_ioc` (25 indicators) | Not seen |
| "Yodeck", "Crypto Webminer", "pwnd.click", "digital signage" | ThreatCluster, 7-day window | 0 clusters |
| karma.js, perfektweb.js, wasm0, wasm1 SHA-256 | ScanMalware JS fingerprint search | Not found |
| Widget URL | Wayback Machine | No capture |
| "pentestminer", "pwnd.click", "babykazi", "upcheck.cloud" (exact) | Tavily, Exa, web search | Nothing relevant |
| "CrySpeed" with miner terms | Exa, Firecrawl | No miner by that name |
| WebGPU, SHA-256, lottery, LuckyHash, CrySpeed | Mining service's integration, home, guide and info pages | 0 hits |
| `thelifewillbefine[.]de`, lokiloki proxies | NoCoin filter list v228 (full text) | Not present |
| Family domains | uBlock Origin "Resource abuse" list | Not present |
| Flood, command-execution, data-theft code | All decoded library layers (two independent scans) | None |
| Wallet, fee address, second pool, fallback host list | All decoded library layers | None |
| 60-second timer or keepalive | All decoded library layers | None |
| Yodeck web copy of the Incident Report, blog post, help article | yodeck.com via Tavily, Firecrawl | None |
| Mining, cryptocurrency, botnet, DDoS wording | All ten Yodeck status posts, both customer emails, Yodeck's archived Reddit replies | None |
| Entry vector, "LAN", "browser" on the status page | All status posts, Dec 20-22 | None |
| Statements from other signage vendors (ten checked) | Tavily, Exa, web search | None |
| Own statement by Ez Ad TV | Web search | None found |
| Security-press coverage beyond one outlet | Major security news sites | None found |
| Regulator or CERT notice | Web search | None |
| Earlier Yodeck security incident | Status history to 2023; web search | None |
| Signage or kiosk cryptojacking precedent | Exa | None (TV boxes only) |
| Antivirus detection names for the libraries | Tavily, Exa | None |
| Open ports and JARM for 130.12.181[.]214 and pool ports | Available connectors | Not obtained |
| First certificate for `lokilokione[.]de` in 2024 | crt.sh (HTTP 502), ScanMalware CT (2026 only) | Not confirmed |

---

## 9. Retraction log

Claims corrected during this research, including those found by the independent verifier. Correcting the record is part of the method.

| Original claim | Correction | Why | Date |
|---|---|---|---|
| Players sent a **"C2 beacon"** to 202.61.204[.]169:10007 about once a minute. | The traffic is likely the mining library's own pool WebSocket (`lokilokithree[.]de:10007`), not attacker command and control. Moderate confidence. | Decoded endpoint, DNS resolution, IP ownership, and a 2022 report listing the IP for the same service | 2026-12-22 |
| 202.61.204[.]169 and 89.58.15[.]35 are **attacker-owned**. | Both are servers of the public Crypto Webminer service. Moderate confidence. Attacker-controlled indicators are `pwnd[.]click`, its subdomains and, from Dec 21-22, 130.12.181[.]214. | PTR record, certificate-time DNS, shared certificate, 2022 vendor IOC list | 2026-12-22 |
| **Yodeck said** the code ran in the player's browser, mined cryptocurrency, ran a botnet and could not reach the rest of the system or LAN. | SignageList (PR #476) reported that Yodeck had said this. No Yodeck text found says it. Yodeck's Incident Report says it found no evidence of connections to other devices or network scanning but cannot rule this out, because players keep no network history. | Verifier read all status posts, both emails and Yodeck's archived Reddit replies | 2026-12-22 |
| The isolation wording **appears to come from the customer email**. | Neither archived customer email contains it. Its only source is SignageList. | Verifier read both emails in full | 2026-12-22 |
| The entry vector is **reported only by invidis**; the customer emails are not public. | Yodeck's own emailed Incident Report (archived copy) names a file-conversion component as the first step on Dec 19, and invidis reports the same. Both trace to Yodeck. The "crafted file" detail comes from the invidis interview. | Archived Incident Report found and verified | 2026-12-22 |
| **Yodeck said** the code mined and ran a botnet (ATT&CK rows T1584.005 and T1496.001). | SignageList and customers describe the flooding and mining; Screenly's CEO spoke of miners and DDoS hosts. Yodeck's own texts say only "malicious widget", "unauthorised App" and "malware". | As above | 2026-12-22 |
| Trade press: signage providers attacked "from Sunday onward, **Yodeck first**". | invidis's update of 22 Dec (05:00 CET), citing Yodeck analysis including the crypto wallet, says one actor infiltrated at least six CMS platforms, the first on Dec 16 and the rest on Dec 19-21. Single source. | Article updated after first retrieval | 2026-12-22 |
| A page on `ez.pwnd[.]click` was titled after a second signage product, **name withheld**. | The trade press now names **Ez Ad TV** among the platforms infiltrated. The host and its title independently fit that report. | invidis update [S10] | 2026-12-22 |
| `ddos.pwnd[.]click` is **Cloudflare-proxied, origin unknown**. | From Dec 22 it has its own Let's Encrypt certificate (shared with `ez.pwnd[.]click`, not before 06:26:15 UTC) and resolves to 130.12.181[.]214. Its origin during the Dec 20 flood is still unknown. 130.12.181[.]214 was upgraded from "low - candidate" to Cluster B, moderate confidence. | Cert Spotter and passive DNS | 2026-12-22 |
| The vendor firewall doc lists a **seven-host egress list**, updated 2026-08-26. | The doc (last updated 2026-12-09) lists **nine** outbound hosts: seven `dsbackend` hosts plus two Google Fonts hosts for Interactive Playlists. | Verifier re-fetched the doc | 2026-12-22 |
| CVE-2026-125396 was **published on NVD on 2026-11-09**. | NVD published it on **2026-11-10** (00:17 UTC). | NVD API | 2026-12-22 |
| Customer **email 1 send time not recovered**. | The archived copy shows it sent Sunday 2026-12-20, **19:14 UTC**. | Archive page metadata | 2026-12-22 |
| `luckyhash01` is the library's **fallback worker name**. | The embed default and submit fallback worker is `CRY`; `luckyhash01` is a fallback in one code path only; the shipped configuration sets worker `x`. LuckyHash lineage stays "likely". | Verifier re-read the decoded core | 2026-12-22 |
| `lokilokione[.]de` got its **first certificate on 2024-05-07**. | Only the DENIC last-changed date (2024-05-07) is confirmed. The 2024 certificate date is unconfirmed. | crt.sh unavailable; other CT data starts in 2026 | 2026-12-22 |
| StatusGator **displays times in US Eastern**. | Display time zone not confirmed. The UTC values used here agree either way. | Verifier's copy rendered differently | 2026-12-22 |
| HTTP flood mapped to **T1498.001** Direct Network Flood. | T1498.001 describes volumetric network floods. An HTTP request flood fits T1499 (.002 or .003) better. | ATT&CK pages re-checked | 2026-12-22 |
| The block-list status post gives **ports 10007 and 10008**. | The status post gives no ports. The ports come from the emailed Incident Report. | Verifier re-read both | 2026-12-22 |
| The **1.25 MB** file fetched from the vendor bucket was the malicious widget package. | The size is one customer's log entry. It does not match one compressed library (about 0.58 MB) or both together (about 1.16 MB). What the object was is not established. | Deflate test, repeated by the verifier | 2026-12-22 |
| Old YARA rule-3 note: CrySpeed strings are **visible only after decoding** or in memory. | Most single-token CrySpeed strings **are visible in the raw files**; that layer's string array is plain. Only strings with spaces need decoding. | Rule test against the raw files | 2026-12-22 |
| The second embedded wasm module is a **Cryptonight** engine. | It is a multi-algorithm CPU hasher (Cryptonight family plus Chukwa, GhostRider, Flex, MinotaurX, x16rt, Allium, CPUpower). | wasm string and export analysis, verified | 2026-12-22 |
| `euploading[.]com` was "seen earlier in the case" by a reputation service. | Yodeck itself published it, as a domain to look for among account users. | Incident Report email [S5] | 2026-12-22 |
| Yodeck's first status post came at about **02:00 UTC**. | It came at **01:13:03 UTC** on Dec 20. | Status RSS feed [S1] | 2026-12-22 |
| Screenly and NoviSign were "also targeted" (unqualified). | Screenly reports attempts and **no** compromise. NoviSign reports an outage and recovery; "attack" comes only through the trade press. | [S10][S11][S16] | 2026-12-22 |

---

## 10. Methodology

| Element | How it was done |
|---|---|
| **Structure** | A master agent wrote a brief with binding standing orders. Five research agents covered the timeline, infrastructure, static malware analysis, the criminal-service ecosystem, and the entry vector and attack surface. |
| **Independent verification** | A separate verifier re-fetched the sources behind the 72 most load-bearing claims and re-ran the decoders with its own independent checks (an RC4 re-implementation, a base64-to-wasm decode with hashing, and an API scan). Result: **61 confirmed, 5 partly confirmed, 5 contradicted, 1 not checked**. Every contradiction and partial is in the [retraction log](#9-retraction-log); the unchecked claim was dropped. |
| **Collection** | Connector tools only (search, scrape and threat-intel connectors). No browser and no direct requests to attacker or suspect hosts. |
| **Static analysis** | No sample, JavaScript or WebAssembly was executed or instantiated. Decoders were re-implemented in Python. Only parse-only libraries were used. |
| **Source tags** | Every finding carries PUBLISHED, NOVEL, CORROBORATED or EXCLUDED, with source and retrieval date in the working notes. |
| **Estimative language** | ICD-203 likelihood words; confidence stated separately. |
| **Attribution** | No actor, person, group or country is named. "Attribution not supported" is stated where relevant. |
| **OPSEC and ethics** | No direct contact with attacker hosts. No attempt to get past the vendor's block on its storage bucket, and no path guessing. No logins, accounts, form submissions or contact with anyone. Text on fetched pages was treated as evidence, never as instructions; one page was reported to carry tags addressed to automated agents, which were not followed (unverified: the verifier did not fetch that site). |
| **Sanitisation** | Customer-side evidence is described only as "one affected Yodeck customer's player memory". No host names, user names, internal identifiers or customer names are published. Only vendors that made their own public statements, or that the trade press named in connection with this actor, are named. |
| **Quotation** | Sources are paraphrased. At most one short quote per source. |

---

## 11. Sources

Retrieved 2026-12-22 UTC unless stated. URLs that are themselves indicators are defanged.

1. Yodeck. Status page RSS feed (updates 2026-12-20 to 2026-12-22). https://status.yodeck.com/feed
2. Yodeck. Status incident list. https://status.yodeck.com/incidents
3. Yodeck. Status incident 1163146, block list (2026-12-21 21:23 UTC). https://status.yodeck.com/incident/1163146
4. Yodeck. Customer email "Important Security Notice" (sent 2026-12-20 19:14 UTC), third-party archive copy. https://www.sequenzy.com/email-examples/brands/yodeck/emails/important-security-notice-regarding-your-yodeck-account
5. Yodeck. Customer email "Incident Report: Yodeck 19th December 2026" (sent 2026-12-21 17:05 UTC), third-party archive copy. https://www.sequenzy.com/email-examples/brands/yodeck/emails/incident-report-yodeck-19th-december-2026
6. r/digitalsignage thread on Yodeck player issues, Wayback capture 2026-12-20 12:07:18 UTC. https://web.archive.org/web/20261220120718/https://www.reddit.com/r/digitalsignage/comments/1yp8862/anyone_else_having_issues_with_yodeck_players/
7. SignageList. Pull request #476 (2026-12-20). https://github.com/SignageList/signagelist/pull/476
8. SignageList. Incident record for the Yodeck breach. https://raw.githubusercontent.com/SignageList/signagelist/main/data/incidents/2026-12-breach-of-yodeck-s-cloud-pushes-cryptomining-and.yaml
9. invidis. "CMS: Yodeck Recovers After Serious Security Incident" (2026-12-21). https://invidis.com/news/2026/12/cms-yodeck-recovers-after-serious-security-incident/
10. invidis. "Breaking: CMS Providers Under Attack" (2026-12-21, updated 2026-12-22 05:00 CET). https://invidis.com/news/2026/12/breaking-cms-providers-under-attack-digital-signage-industry-on-alert/
11. invidis. Interview with Screenly's CEO on the cyberattacks (2026-12-21). https://invidis.com/news/2026/12/screenly-ceo-viktor-petersson-on-the-cyberattacks-this-is-a-taste-of-2027/
12. heise online. Data-breach news roundup including Yodeck (2026-12-21). https://www.heise.de/en/news/Data-breaches-hit-IKEA-mydealz-Yodeck-Eurostar-and-Native-Instruments-11568159.html
13. Digital Signage Trends. Post on the Yodeck security incident (2026-12-21; publisher is a Yodeck competitor). https://www.digitalsignagetrends.com/post/yodeck-security-incident-december-2026
14. Digital Signage Pulse. Service disruption and security incident reported by Yodeck (2026-12-20). https://digitalsignagepulse.com/news/service-disruption-and-security-incident-reported-by-digital-signage-software-provider-yodeck/
15. StatusGator. Yodeck Portal user reports. https://statusgator.com/services/yodeck/yodeck-portal
16. NoviSign. Status page, "Temporary suspend of NoviSign services" (2026-12-21 to 2026-12-22). https://novisign.statuspage.io/
17. Yodeck. Introduction to custom widgets (documentation, updated 2026-10-30). https://www.yodeck.com/docs/user-manual/introduction-to-custom-widgets
18. Yodeck. Player HTTP API (documentation). https://www.yodeck.com/docs/user-manual/player-http-api/
19. Yodeck. HTML widget packaging (documentation). https://www.yodeck.com/docs/user-manual/html-widget-packaging/
20. Yodeck. Ports to allow for players on restricted networks (documentation, updated 2026-12-09). https://www.yodeck.com/docs/user-manual/i-have-a-restricted-network-which-ports-do-i-need-to-whitelist-for-the-yodeck-players/
21. Yodeck. Digital signage security. https://www.yodeck.com/digital-signage-security
22. Yodeck. Security introduction (documentation). https://www.yodeck.com/docs/user-manual/security-introduction
23. Yodeck. Setting up the Windows player (documentation, updated 2026-12-04). https://www.yodeck.com/docs/user-manual/setting-up-the-new-windows-player-with-the-yodeck-software
24. Electron. Security tutorial. https://www.electronjs.org/docs/latest/tutorial/security
25. BrightSign. Node.js documentation. https://docs.brightsign.biz/develop/nodejs
26. Screenly. Secrets and where code runs. https://www.screenly.io/docs/apps/overview/secrets-and-where-code-runs/
27. Arista NDR Labs. "EverythingIsLife: A Masquerading Cryptocurrency Mining Campaign" (2022-07-18). https://arista.my.site.com/AristaCommunity/s/article/EverythingIsLife-A-Masquerading-Cryptocurrency-Mining-Campaign
28. c/side. "Cryptojacking is dead, long live cryptojacking" (2025-07-17). https://cside.com/blog/cryptojacking-is-dead-long-live-cryptojacking
29. LuckyHash. Open-source WebGPU Bitcoin miner repository (created 2026-08-10) and project page. https://github.com/dungvn3000/luckyhash ; https://luckyhash.dev/about.html
30. Crypto Webminer. Integration page (operator's own site). hxxps://crypto-webminer[.]com/integrate.html
31. Crypto Webminer. Mining guides (operator's own site). hxxps://crypto-webminer[.]com/miningguides.html
32. Konoth et al. "MineSweeper: An In-depth Look into Drive-by Cryptocurrency Mining and Its Defense" (ACM CCS 2018). https://research.vu.nl/ws/files/75429140/MineSweeper_An_in_depth_look_into_drive_by_cryptocurrency_mining_and_its_defense.pdf
33. Varlioglu et al. Cryptojacking after Coinhive (arXiv 2001.02975, 2020). https://arxiv.org/html/2001.02975v3
34. NoCoin adblock filter list, version 228 (2026-05-20). https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/nocoin.txt
35. Weyns, Smaragdakis, Griffioen. DStat services and DDoS power proofs (ACM CCS 2026). https://gsmaragd.github.io/publications/CCS2026-DStat/CCS2026-DStat.pdf
36. dstatbot. Request-count dstat directory. https://www.dstatbot.com/dstat/request-count
37. Cloudflare. "An introduction to JavaScript-based DDoS" (2015-04-30). https://blog.cloudflare.com/an-introduction-to-javascript-based-ddos/
38. Cloudflare. "Mobile ad networks as DDoS vectors" (2015-09-25). https://blog.cloudflare.com/mobile-ad-networks-as-ddos-vectors/
39. Browser-based DDoS attacks and their economics (USENIX WOOT 2015). https://christian-rossow.de/publications/cashcannon-woot2015.pdf
40. Citizen Lab. "China's Great Cannon" (2015). https://citizenlab.ca/research/chinas-great-cannon/
41. CERT-UA. BrownFlood advisory (2022-04-28). https://cert.gov.ua/article/39925
42. MDN Web Docs. CORS errors. https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS/Errors
43. UK NCSC. Advice on malicious software used to mine cryptocurrency (2018). https://www.ncsc.gov.uk/guidance/ncsc-advice-malicious-software-used-illegally-mine-cryptocurrency
44. Bijmans et al. Cryptojacking measurement (USENIX Security 2019). https://www.usenix.org/system/files/sec19-bijmans.pdf
45. Huntress. Rapid response: Samsung MagicINFO 9 server flaw (2025). https://www.huntress.com/blog/rapid-response-samsung-magicinfo9-server-flaw
46. CISA and FBI. Guidance for MSPs and customers affected by the Kaseya VSA supply-chain ransomware attack (2021-07-04). https://www.cisa.gov/news-events/alerts/2021/07/04/cisa-fbi-guidance-msps-and-their-customers-affected-kaseya-vsa-supply-chain-ransomware-attack
47. CISA. Supply chain attack against 3CXDesktopApp (2023-03-30). https://www.cisa.gov/news-events/alerts/2023/03/30/supply-chain-attack-against-3cxdesktopapp
48. CISA. Advisory AA25-163A (2025-06-12). https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-163a
49. Veracode. A note about Polyfill (2024). https://www.veracode.com/blog/a-note-about-polyfill/
50. TechCrunch. Cyberhaven says it was hacked to publish a malicious update to its Chrome extension (2024-12-27). https://techcrunch.com/2024/12/27/cyberhaven-says-it-was-hacked-to-publish-a-malicious-update-to-its-chrome-extension/
51. CISA. Internet of Things Acquisition Guidance (2020). https://www.cisa.gov/sites/default/files/publications/20_0204_cisa_sed_internet_of_things_acquisition_guidance_final_508.pdf
52. CISA and partners. Enhanced Visibility and Hardening Guidance for Communications Infrastructure (2024). https://www.cisa.gov/resources-tools/resources/enhanced-visibility-and-hardening-guidance-communications-infrastructure
53. CISA. Internet Exposure Reduction Guidance. https://www.cisa.gov/resources-tools/resources/exposure-reduction
54. UK NCSC. Security architecture anti-patterns. https://www.ncsc.gov.uk/paper/security-architecture-anti-patterns
55. UK NCSC. Principles of supply chain security. https://www.ncsc.gov.uk/collection/supply-chain-security/principles-supply-chain-security
56. CISA and NIST. Defending Against Software Supply Chain Attacks (2021). https://www.cisa.gov/resources-tools/resources/defending-against-software-supply-chain-attacks
57. NIST. SP 800-161r1, Cybersecurity Supply Chain Risk Management Practices. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-161r1.pdf
58. MITRE ATT&CK. Technique pages T1190, T1195.002, T1059.007, T1584.005, T1496, T1499, T1071.001, T1571. https://attack.mitre.org/techniques/T1190/ (and sibling pages)
59. Tria.ge. Report 261221-wedddsyy2k, yodeck-player-2.224.4-x64.exe (submitted 2026-12-21). https://tria.ge/261221-wedddsyy2k
60. .click registry. RDAP record for pwnd[.]click. hxxps://rdap.registry[.]click/rdap/domain/pwnd[.]click
61. Cert Spotter. Certificate issuances for pwnd[.]click and lokilokione[.]de. hxxps://api.certspotter[.]com/v1/issuances?domain=pwnd[.]click&include_subdomains=true
62. urlscan.io. Search results for the pwnd[.]click domain and stored result 01a2917e-347f-7069-ae18-05b4996dbd5c (2026-12-20). https://urlscan.io/result/01a2917e-347f-7069-ae18-05b4996dbd5c/
63. ipinfo.io. Records for 202.61.204[.]169, 89.58.15[.]35 and 130.12.181[.]214. hxxps://ipinfo[.]io/202.61.204[.]169
64. Monerica. Monero browser-mining economics (network figures of 2026-10-19). https://blog.monerica.com/articles/monero-browser-mining
65. RandomX-bonanza. WebAssembly RandomX benchmarks (repository created 2026-05-22). https://github.com/aa022/RandomX-bonanza
66. XMRig. Benchmark submission, Intel N100. https://xmrig.com/benchmark/6xhZhk
67. NVD. CVE-2026-125396 (published 2026-11-10), CVE-2026-101892, CVE-2026-151084 (candidate vulnerability classes only; none linked to Yodeck). https://nvd.nist.gov/vuln/detail/CVE-2026-125396 ; https://nvd.nist.gov/vuln/detail/CVE-2026-101892 ; https://nvd.nist.gov/vuln/detail/CVE-2026-151084
68. Netlab 360. Early warning: ADB.Miner (2018). https://blog.netlab.360.com/early-warning-adb-miner-a-mining-botnet-utilizing-android-adb-is-now-rapidly-spreading-en/

---

## Disclaimer

This is **independent research**. It is not affiliated with, sponsored by or endorsed by Yodeck, Flipnode LLC, Screenly, NoviSign, Ez Ad TV or any other vendor. Facts are as of **2026-12-22**. Vendor statements are reported as statements, not as verified facts. Indicators change: domains are re-registered, IPs are reassigned, and services move. Re-check indicators before long-term blocking. Detection content is provided as-is; test and tune before production use. Do not use the indicators in this repository to probe or interact with attacker-controlled hosts.

---

**Author:** Yanky Wilson — [github.com/yankywilson](https://github.com/yankywilson)

Licence: text CC BY 4.0, detections and indicator files MIT. See [LICENSE](LICENSE).
