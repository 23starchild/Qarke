# Canonical Baseline — China's Digital-Ecosystem Endpoints

**Ruling date:** 2026-11-28 EST / 2026-11-29 UTC
**Pipeline:** A3/A1 survey (2026-11-28 ~22:41 EST) → J12/J15/J3 verification (2026-11-28 ~22:53 EST) → I2 Ascertain + I5 Establish (this ruling)
**Status:** CANONICAL RULING for permanent retention in the Master Chronicle. Do not edit the Master Chronicle from here — this file is the deliverable, ready to be folded in.
**Method:** passive public sources only. No probing, no requests to Chinese infrastructure, no IP addresses recorded, no coordinates, no cable mapping, no routes — per the Commander's standing orders.
**Grades:** CONFIRMED = primary/operator source or two independent reputable sources. PUBLIC-REPORT = single reputable report. UNPROVEN = claimed but not established. UNVERIFIED = could not be confirmed; a valid output, not a failure.

---

## Part A — I2 Fact Sheet: the five open items, resolved

### Item 1 — Per-city root-server instance counts, mainland China

**L-root per-city: CONFIRMED.** From ICANN's own live IMRS map (`dns.icann.org/imrsmap/json/map.latest.yaml`, crawled 2026-11-29 04:12 UTC), 8 sites / 14 instances, all operational, all Global type, IPv4 + IPv6:

| City | Site ID | L-root instances |
|---|---|---|
| Beijing | cn-bjd | 4 |
| Zhengzhou | cn-cgo | 2 |
| Kunming City | cn-knm | 2 |
| Xining | cn-xnt | 2 |
| Wuhan | cn-nhn | 2 |
| Changsha City | cn-cna | 1 |
| Shanghai | cn-pvg | 1 |
| Haikou | cn-hko | 1 |
| **Total** | | **14 across 8 sites** |

Corroborated by ICANN's L-root Activity and Incident Report for January 2026, which lists Changsha City, Kunming City, and Beijing among L-root cities and records 266 L-root instances in 82 countries at end-January 2026. Note: the January 2026 report's city list and the live map agree on the China set; the live map is the fresher source and governs.

**Full cross-letter per-city table: UNVERIFIED.** The national total stands (25 sites / 31 instances, letters A, D, F, I, J, K, L, as of 26 Sep 2026 — operator data via root-servers.org, compiled by tldlist.us). L-root accounts for 8 of those 25 sites and 14 of those 31 instances. The remaining 17 sites / 17 instances across letters A, D, F, I, J, K have no current per-city breakdown from one source. The root-servers.org front page as fetched (crawled 2026-11-29 03:56 UTC) is NOT usable for this table: its Beijing row reads "Instances: 1", which contradicts ICANN's own operator data (Beijing alone holds 4 L-root instances), and it lists only a subset of mainland sites (Beijing, Chongqing, Hangzhou, Nanning, Shenzhen in the fetched view — far short of the 25 established sites). Verification stopped at that contradiction; the front-page rendering cannot be reconciled from the fetch.
**What would resolve it:** per-operator maps for the other letters (Verisign A/J, University of Maryland D, ISC F, Netnod I, RIPE NCC K), or a per-letter extraction of root-servers.org's underlying data.

### Item 2 — Azure China East 3's city

**CONFIRMED: Nantong, Jiangsu.** Upgraded from PUBLIC-REPORT.
- Microsoft's own data-residency page lists China East 3's location as "Jiangsu" — operator-primary for the province. Shanghai is a directly-administered municipality, not in Jiangsu, so the Shanghai claim contradicts Microsoft's own listing.
- azurespeed (dedicated Azure tracker, current): "China East 3 — Nantong", paired with China North 3, "Reserved for China North 3 customers requiring in-country disaster recovery."
- SAP SOC 1 audit report: "China East 3 (Jiangsu)" — independent audited document, agrees on the province.
- Dissent on record: appinchina and fluffystack list China East 3 as Shanghai. Both are general cloud-region guides; neither outweighs Microsoft's own province listing plus the audit report. The Shanghai claim is set aside as stale/erroneous, not deleted — it stays named here so a future check can re-test it.
- Microsoft's region list itself gives physical location "n/a" for all China regions, so there is no operator contradiction to the Nantong finding — only the absence of an operator city name.

### Item 3 — Who owns the ALC landing point at Lingshui, Hainan

**CONFIRMED: China Unicom's Hainan Lingshui International Submarine Cable Landing Station.** Upgraded from PUBLIC-REPORT.
- China Unicom statement, May 2026 (Gan Quan, deputy general manager of China Unicom's Hainan provincial branch, via ThreatCluster 2026-05-15): the main structure of China Unicom's Hainan Lingshui International Submarine Cable Landing Station (Lingshui Li autonomous county) was completed May 2025 after 80 days of construction, and "the station served as a critical hub for both the SEA-H2X and ALC cable systems." Freshest operator statement, and it names the station as the hub for ALC explicitly.
- Corroboration: TeleGeography's Submarine Cable Map and GeoCables both list Lingshui, China as an ALC landing point (GeoCables: 2 cables at Lingshui — ALC and SEA-H2X).
- The competing 2024 submarinenetworks report ("a new cable landing station owned by China Telecom" in Lingshui) is retired to **UNPROVEN**: a single older report, written before the station was built, never repeated in any 2026 reporting. No 2026 source supports a second Lingshui station. China Telecom's documented self-built-station program is at Chung Hom Kok, Hong Kong (its first self-built landing station outside mainland China — submarinenetworks, May 2026).
- Landing place was already CONFIRMED (Lingshui, no new station); this ruling closes the owner question on the public record.

### Item 4 — "34 live general-access cloud regions across 5 providers"

**CONFIRMED — by independent provider-primary arithmetic, with a corrected composition.** Upgraded from PUBLIC-REPORT (single source family, Epoch AI). The headline total reproduces exactly from the providers' own public region lists, counted as distinct provider-city pairs in mainland China, excluding Hong Kong and excluding restricted/local/preview regions:

| Provider | Cities | Count |
|---|---|---|
| AWS China | Beijing, Ningxia | 2 |
| Azure China | Beijing, Shanghai, Zhangjiakou, Nantong | 4 |
| Alibaba Cloud | Beijing, Shanghai, Hangzhou, Shenzhen, Qingdao, Zhangjiakou, Hohhot, Ulanqab, Chengdu, Guangzhou, Heyuan | 11 |
| Tencent Cloud | Beijing, Shanghai, Nanjing, Guangzhou, Shenzhen, Chengdu, Chongqing, Zhongwei | 8 |
| Huawei Cloud | Beijing, Shanghai, Guangzhou, Shenzhen, Guiyang, Qingdao, Ulanqab, Wuhu, Hohhot/Helin'geer | 9 |
| **Total** | | **34** |

Sources: AWS — amazonaws.cn (Sinnet Beijing, NWCD Ningxia). Azure — Microsoft docs (6 regions) + azurespeed + SAP audit (East 3 = Nantong, Item 2 above). Alibaba — Alibaba Cloud's own regions-and-zones documentation, current (11 general-access cities; Wuhan is listed explicitly as "Wuhan – Local Region" and is excluded; Nanjing is "in invitational preview" and is excluded). Tencent — Tencent official region docs (survey, CONFIRMED). Huawei — Huawei's own Direct Connect documentation (CN North3 = Helin'geer-Nanqu/Beiqu/Xiqu; OBS regions doc lists CN North3 / cn-north-12 as a standard region with a public endpoint).

**Two composition corrections vs. the verification pass (they cancel; the total is unchanged):**
- Huawei is **9 cities, not 8**. The Epoch presentation table lists CN North3 as "Beijing" — wrong. Huawei's own docs place CN North3 at Helin'geer (Horinger), Hohhot area, Inner Mongolia: three sites (Nanqu, Beiqu, Xiqu), matching the "same-city three centers" (West, South, North) availability-zone structure. Epoch's own deeper analysis ("What Huawei's Horinger data center reveals", epoch.ai) agrees: "North China 3 (Horinger)" with three zones serving "Huawei's general cloud compute offering" — i.e. it IS general-access. The presentation table's "Beijing" is contradicted by Huawei's own documentation and by Epoch's own analysis.
- Alibaba is **11 general-access cities, not 12**. No Zhongwei region (cn-zhongwei) appears in Alibaba's current provider-primary region lists (two Alibaba Cloud documentation pages checked); the earlier composition counted a Zhongwei that the provider docs do not list. Zhongwei is a Tencent Cloud region (counted under Tencent). Nanjing remains invitational preview, Wuhan remains a Local Region — both excluded.

**Counting rules (fixed):** one count per provider per city; a city hosting several providers counts once per provider. Excluded: Hong Kong SAR (not mainland), invitation-only regions (Huawei CN South-Guangzhou-InvitationOnly), Local Regions (Alibaba Wuhan), invitational previews (Alibaba Nanjing), finance/industry regions (Tencent).

### Item 5 — The 99.999% ALC + SEA-H2X dual-landing reliability claim

**Split verdict: attribution CONFIRMED; the figure itself UNPROVEN.**
- **CONFIRMED that China Unicom made the claim.** Two independent reports of the same operator statement: ThreatCluster (2026-05-15) and ChinaTechNews (2026-05-19), both reporting China Unicom claiming millisecond-level automatic switching at 99.999% reliability for the ALC + SEA-H2X dual-landing across Hong Kong, Hainan, and Singapore. Provenance established; this is no longer a single-source claim.
- **UNPROVEN as a measured fact.** The figure is an operator assertion about a system not yet in full commercial operation (ALC ready-for-service Q1 2027; SEA-H2X commercially launched 22 Jul 2026). No independent measurement, SLA publication, or operational availability record exists. The 30ms low-latency compute-power circle is in the China Mobile PR and stands as a design claim.
- **What would resolve it:** published availability or SLA data after ALC enters service (expected Q1 2027), or an independent measurement of dual-landing failover.

---

## Part B — Canonical Endpoint Register

Every endpoint pinpointed in the verification, with its final grade. Historical facts are marked as such where the current picture has superseded them.

### B1. Internet exchange points

**National IXPs (3) — CONFIRMED.** Beijing, Shanghai, Guangzhou. All international traffic in/out of China passes through one of these three. Cloudflare China whitepaper Q3 2025 + Cloudflare blog; MIIT via Pinsent Masons (2015).

**Core IXPs (5) — CONFIRMED.** Chengdu, Wuhan, Nanjing, Xi'an, Shenyang. Second-tier national exchange layer. Cloudflare whitepaper + blog.

**National new-type IXPs (4) — CONFIRMED** (capacities CONFIRMED from two PeeringDB-derived trackers agreeing; membership PUBLIC-REPORT as a dated snapshot — membership moves ±1 by snapshot date):

| IXP | City | Members (Nov 2026) | Capacity |
|---|---|---|---|
| CNIX — China Internet Exchange | Beijing | 20 (ISOC Pulse) / 19 (PeeringDB mirror) | 2.28 Tbps |
| SHIXP — National (Shanghai) New-Type IXP | Shanghai | 19 (ISOC Pulse) / 20 (PeeringDB mirror) | 2.21 Tbps |
| NNIX — National (Hangzhou) New-Type IXP | Hangzhou | 10 | 1.31 Tbps |
| CNIX (Qianhai) — Shenzhen Qianhai New-Type IXP Co. | Shenzhen (Qianhai) | 9 | 1.04–1.05 Tbps |

The four new-type IXPs are APIX members as of Sep 2026. PeeringDB lists 20 exchanges in China total (including 1-member ones); ISOC Pulse counts 13 IXPs with 3+ members (Nov 2026).

**CHN-IX — CONFIRMED.** First carrier-neutral IXP in mainland China, launched Dec 2015, Beijing. Founded by ChinaCache, technical partner AMS-IX, strategic agreement 25–26 Nov 2015. Current access points: Beijing (Atecsys DC, Tianzhu Free Trade Zone, Shunyi, near Beijing Capital Airport), Guangzhou, Shanghai, Tianjin, Hangzhou. Members: 7. Sources: APNIC Blog ("Building CHN-IX", Apr 2016) + ChinaCache/AMS-IX press release (GlobeNewswire/PR Newswire, Nov 2015) + Wikipedia + DCD.

**Smaller commercial/regional exchanges — PUBLIC-REPORT** (PeeringDB via ISOC Pulse, Nov 2026): ZXIX Hangzhou (25 members, largest by count, 43.30 Gbps declared port speed — mostly small/research networks); TOHU IX Guangzhou (18); LoLi-IX Ningbo (11); CN-IX / CN-IX-SH Shanghai (4 members, 261 Gbps); Better CNIX Shanghai (22 members, 27 Gbps); IXPSU Hangzhou (5); AKIX Chengdu (5); ZXIX Wuhan (3).

**7 additional backbone access points (2015) — CONFIRMED.** MIIT announcement 12 Jan 2015, corroborated by PCWorld + Pinsent Masons: 3,000+ km fiber, ¥2.9B (~$477M), cities incl. Chengdu, Xi'an, Zhengzhou; driven by the three state carriers. (Announced as a plan Oct 2013, built Jan 2015.)

### B2. Carrier backbones — CONFIRMED

APNIC-registry-anchored. All international traffic must pass through the three state carriers' gateways, with border inspection at Beijing, Shanghai, or Guangzhou.

| Network | AS | APNIC registry name | Role |
|---|---|---|---|
| ChinaNet 163 | 4134 | CHINANET-BB | China Telecom standard backbone; most ordinary traffic |
| CN2 / CN2 GIA | 4809 | CN2-BB | China Telecom premium backbone; CN2 GIA stays on CN2 end-to-end |
| CTGNet | 23764 | — | China Telecom Global international network; meets AS4809 at the border |
| China169 | 4837 | CU169-BACKBONE | China Unicom main backbone |
| CUII | 9929 | CNC-BACKBONE | China Unicom premium backbone ("A network"); ex-CNCNET, rebuilt as Unicom Industrial Internet Backbone |
| China Unicom Global | 10099 | CUG-BACKBONE | Unicom international gateway arm (note: "CU 10099" is marketed as premium, but 10099 is the gateway arm; the premium backbone is 9929) |
| CMNET | 9808 | CHINAMOBILE-CN | China Mobile domestic network |
| CMI | 58453 | CMI-INT-HK | China Mobile International standard network |
| CMIN2 | 58807 | CMI-INT-AS | China Mobile International premium network; registered Jan 2013; aimed at CN2 GIA |
| CERNET | 4538 | — | National academic/research network; Tsinghua University / CERNET Center, Ministry of Education; ORIENTplus to GÉANT, TransPAC3 to Internet2 |

### B3. International gateways / communication accesses

**11 international communication accesses — CONFIRMED** (Springer, CNCERT 2020 paper): Beijing, Shanghai, Guangzhou, Kunming, Nanning, Urumqi, Hohhot, Fuzhou, Xiamen, Harbin, Shenzhen.

**ITU deck, May 2015 (MIIT Telecom Planning & Research Institute) — CONFIRMED as historical structure:** 3 international gateways (Beijing, Shanghai, Guangzhou) + 6 regional gateways (Kunming, Nanning, Urumqi, Fuzhou, Xiamen, Harbin) + smaller border gateways (Shenzhen, Dongguan, Fuyuan, Suifenhe, Alashankou). By end-2014: 6 submarine landing stations with 8 international cables; 19 cross-border terrestrial stations to 11 adjacent countries; >7,600 Gbps cross-border land capacity.

### B4. DNS root-server instances, mainland China

**National total — CONFIRMED: 25 sites / 31 instances, letters A, D, F, I, J, K, L, as of 26 Sep 2026.** Operator data published at root-servers.org, as compiled by tldlist.us (page crawled 29 Nov 2026). Hong Kong SAR counted separately: 7 sites / 12 instances, letters E, F, H, K, M. Global context on the same date: 1,572 operational sites / 2,028 instances (per-letter lists), headline 2,045 operational instances.

**L-root per-city — CONFIRMED** (ICANN live IMRS map, 2026-11-29): Beijing 4, Zhengzhou 2, Kunming City 2, Xining 2, Wuhan 2, Changsha City 1, Shanghai 1, Haikou 1 — 8 sites / 14 instances. L-root hosts, pinpointed: CNNIC, ZDNS (Beijing Engineering Research Center), BII (Beijing Internet Institute), VNET (21Vianet). First IMRS in eastern China: Shanghai, 3 Sep 2019 (ICANN announcement, primary source) — third IMRS in China, equipment/bandwidth by Shanghai Telecom, joint activity with CNNIC.

**Cross-letter per-city table — UNVERIFIED** (see Item 1 above). L-root is the only letter with a current per-city count established.

**Historical per-letter picture — CONFIRMED as historical, superseded on counts:** ~2020–21: F-root Beijing/Hangzhou/Chongqing/Xining; I-root Beijing; J-root Beijing/Hangzhou; K-root Beijing/Guangzhou/Guiyang; L-root Beijing/Shanghai/Zhengzhou/Wuhan/Xining/Haikou — 16 instances Dec 2020 (PAM 2022), 22 mainland nodes Nov 2021 (2022 distribution table). The current count (31) is nearly double, and letters A and D now have mainland sites, which the survey listed for neither. Historical host facts hold: F-root Beijing hosted by China Telecom (since 2003); I-root Beijing hosted by CNNIC (since 2005); J-root Beijing hosted by China Unicom (since 2006) — CNNIC 2015 measurement doc + PAM 2022 paper. One I-root instance was found unreachable from all three major ISPs in the 2022 measurement study.

**2010 Beijing I-root tampering — CONFIRMED.** First detected Mar 2010 by a Chilean operator; queries for facebook/youtube/twitter returned forged A records; Netnod withdrew anycast routes until CNNIC secured assurances the tampering would not recur; the Beijing node was one of Netnod's top-5 busiest. Sources: Renesys NANOG49 deck (Madory et al., Nov 2010, primary analysis) + The Register + ACM Queue.

### B5. Submarine-cable landing stations, mainland China

**Count: minimum 10 — PUBLIC-REPORT for the full current enumeration** (single directory source for the complete list; CAICT corroborates the pre-2018 subset). The survey's "nine stations" was the submarinenetworks.com directory's older figure; the survey's own table already listed ten. No cable mapping, no coordinates, no routes — per the standing boundary.

| Station | Operator | Role |
|---|---|---|
| Chongming (Shanghai) | China Telecom | International cable landing station |
| Shantou | China Telecom | International cable landing station |
| Xiamen | China Telecom | International cable landing station |
| Qingdao | China Unicom | International cable landing station |
| Nanhui (Shanghai) ×2 | China Unicom | International cable landing stations |
| Changle (Fujian) | China Unicom | International cable landing station |
| Lingang (Shanghai) | China Mobile | International cable landing station |
| Wenchang (Hainan) | China Mobile | International cable landing station |
| Lingshui (Hainan) | China Unicom | International cable landing station; hub for SEA-H2X and ALC |

**Lingshui — CONFIRMED.** China Unicom's Hainan Lingshui International Submarine Cable Landing Station (Lingshui Li autonomous county); main structure completed May 2025 after 80 days of construction; hub for both SEA-H2X and ALC. Owner: China Unicom (Item 3 above). ALC's Hainan branch lands at this existing station — no additional new mainland station. Sources: China Unicom statement via trade press (ThreatCluster, May 2026); Submarine Cable Map (TeleGeography) and GeoCables list Lingshui as an ALC landing point.

**CAICT 2018 white paper corroboration (pre-2018 set):** by end-2017, four international stations (Qingdao, Shanghai Nanhui, Shanghai Chongming, Shantou); Fuzhou and Xiamen for Taiwan-facing cables; Hong Kong stations at Tseung Kwan O and Chung Hom Kok. GeoCables counts 24 landing points in China total, including domestic cables and Hong Kong — a different scope (all cables, not just international systems).

### B6. .cn registry and China DNS infrastructure — CONFIRMED

**CNNIC** — .cn ccTLD registry; operates .中国/.中國, .公司, .网络; National Internet Registry (APNIC NIR) allocating IP/AS numbers in China; runs SDNS authoritative DNS cloud; publishes national internet statistics. China Internet Network Information Center, under MIIT; founded 3 Jun 1997, Beijing. Sources: CNNIC's own site + Wikipedia + 2026 registry review.

**.cn namespace — CONFIRMED: 20,854,955 .CN domains at June 2025; 32,623,785 total domains** (CNNIC 56th Statistical Report, July 2025, via accesstochina + DomainIncite). .cn is the world's largest ccTLD (ahead of .de at ~17.7M). Note: DomainIncite reports .cn dipped to ~20.77M by end-2026 — PUBLIC-REPORT (see Part C, open item 4).

**2015 CNNIC intermediate-CA incident — CONFIRMED.** Intermediate certificate issued to MCS Holdings (Mideast Communication Systems, Egypt), loaded into a firewall doing SSL MITM, generated certs for Google-owned domains; discovered by Google via Chrome pinning; Google removed CNNIC roots; Mozilla refused CNNIC certs with notBefore on/after 1 Apr 2015. Sources: Mozilla Security Blog (primary, first-hand) + PKI Consortium + Computerworld + Wikipedia.

### B7. Great Firewall — publicly documented architecture

Not one box: a set of on-path middleboxes at the international gateways, layered so a block at one stage rarely slips through another. China has never published an official description; all of this is from measurement research and reporting. Origin: Golden Shield Project, Ministry of Public Security, 1998.

| Layer / fact | Grade | Source |
|---|---|---|
| DNS injection / poisoning — races the legitimate resolver, returns forged IPs for blocked domains (routable third-party IPs, so it looks like a generic failure) | CONFIRMED | USENIX measurement literature via legalclarity + GFW Report |
| IP blocking / blackholing — border routers drop traffic to listed addresses | CONFIRMED | legalclarity + indexinchina + mighil |
| DPI + TCP RST injection — out-of-band inspection of HTTP Host/URL keywords; forged resets to both ends | CONFIRMED | legalclarity + indexinchina + mighil |
| TLS SNI filtering — reads plaintext Server Name Indication, resets blocked handshakes; ~90s–3min residual blocking after | CONFIRMED | legalclarity + GFW Report via indexinchina |
| QUIC filtering — SNI-equivalent filtering on QUIC/HTTP-3, from 7 Apr 2024 | CONFIRMED (start date) | GFW Report via indexinchina; current state less certain — see below |
| Active probing — flags suspect traffic by shape, probes the server to confirm circumvention tools; in use since at least 2011 | CONFIRMED | GFW Report, "How China Detects and Blocks Shadowsocks" (IMC'20 — seven probe types) + Ensafi et al. IMC'15 (Tor probing) + USENIX Security '23 (fully-encrypted-traffic detection) |
| Wallbleed (NDSS 2025) — buffer over-read in the DNS-injection subsystem leaked up to 125 bytes of middlebox memory per crafted query; incorrect patch Nov 2023, fully patched Mar 2024 | CONFIRMED | NDSS 2025 peer-reviewed paper (primary) + censorbib + Security Boulevard |
| Scale — 106,973 domains DNS-blocked of ~7M measured; 41,000 overblocked of 311,000 DNS-list domains; Henan 4,196,532 cumulative; national cumulative 741,542 (Nov 2023–Mar 2025) | CONFIRMED | GFWatch (USENIX Security 2021 lineage); IEEE S&P 2025, "A Wall Behind A Wall" (Henan). Corrections: Henan filtering began Aug 2023 (not just "measured 2025"); measured on one Henan provider from Oct 2023; six other regions showed no such filter; Henan blocks lasted 35.7 days on average vs 173.8 nationally |
| Sep 2025 GFW file leak — 11 Sep 2025, ~600GB total; single archive `mirror/repo.tar` (RPM packaging server) alone ~500GB. Source: Geedge Networks (chief scientist Fang Binxing, a chief developer of the Golden Shield) and the MESA Lab at the Institute of Information Engineering, Chinese Academy of Sciences. Contents: >100,000 documents, internal source code, work logs, configuration files, emails, technical manuals, operational runbooks; Jira and Confluence project data; complete build systems for DPI platforms and code modules for detecting/throttling circumvention tools (DPI methods, SSL fingerprinting, full session logging, aimed at detecting VPNs); Tiangou Secure Gateway (TSG) — a commercial, turnkey platform described as an "off-the-shelf version of the Great Firewall," operating inline at major data centers, able to scale to all national traffic, with per-user rules, plaintext capture (web pages, credentials, attachments), and in-path injection; deployment records: domestic use in Xinjiang, Fujian, Jiangsu; exports to Myanmar (26 data centers, 81 million concurrent TCP connections monitored), Pakistan (allegedly part of "WMS 2.0," total real-time mobile surveillance), Ethiopia, Kazakhstan, and one unnamed Belt-and-Road partner; operational data: raw IP access logs from the three state carriers, packet captures (PCAPs), routing tables, blackhole sinkhole exports, FQDN and SNI databases, application telemetry, "sketch logs" of mobile-app behaviour; document metadata exposing engineer usernames, affiliations, and edit trails. Safety note carried from the sources: researchers warn the archive may contain malware; analyze only in an isolated VM without internet access. The dump is mirrored by Enlace Hacktivista and others. | CONFIRMED | GFW Report primary analysis + DomainTools + HackMag + Georgetown GSSR (four independent sources) |
| 20 Aug 2025 GFW outage — every HTTPS connection reset for ~74 minutes, whatever the site's content | PUBLIC-REPORT | indexinchina, citing GFW Report + Freedom House. GFW Report attributes it to a new device or a known one misbehaving; Freedom House calls it a likely misconfiguration |
| QUIC filtering may have eased — inbound QUIC blocking stopped at most vantage points 30 Sep 2024 and everywhere 13 Mar 2025; a 17 Nov 2026 check found mainland servers still answering QUIC for google.com and youtube.com from outside | PUBLIC-REPORT | pwnsy, citing the 2025 QUIC study |

### B8. Cloud regions / data-center hubs

**AWS China — CONFIRMED, 2 regions:** China (Beijing) cn-north-1, operated by Beijing Sinnet Technology Co., Ltd. (generally available 2016); China (Ningxia) cn-northwest-1, operated by Ningxia Western Cloud Data Technology Co., Ltd. (NWCD, launched 2017). Customers contract with Sinnet/NWCD, not AWS; separate credentials; CNY only. Sources: amazonaws.cn (primary — Region Table and FAQs) + AWS blogs.

**Azure China — CONFIRMED, 6 regions / 4 cities.** Operator: 21Vianet, via Shanghai Blue Cloud Technology Co., Ltd., a subsidiary of VNET Group. China North (Beijing), China North 2 (Beijing), China North 3 (Zhangjiakou, Hebei), China East (Shanghai), China East 2 (Shanghai), China East 3 (Nantong, Jiangsu — Item 2 above). Sources: Microsoft docs (learn.microsoft.com + docs.azure.cn list 6 regions), azurespeed, SAP SOC 1 audit report.

**Alibaba Cloud — CONFIRMED, 11 general-access mainland cities:** Beijing, Shanghai, Hangzhou, Shenzhen, Qingdao, Zhangjiakou, Hohhot, Ulanqab, Chengdu, Guangzhou, Heyuan. Source: Alibaba Cloud's own regions-and-zones documentation (current). Excluded: Wuhan (Local Region), Nanjing (invitational preview). Largest mainland cloud footprint.

**Tencent Cloud — CONFIRMED, 8 general mainland regions:** Beijing, Shanghai, Nanjing, Guangzhou, Shenzhen, Chengdu, Chongqing, Zhongwei (plus finance/industry regions). Sources: Tencent official region docs + independent tracker.

**Huawei Cloud — CONFIRMED, 9 general-access mainland cities:** Beijing (CN North-Beijing1/2/4), Shanghai (CN East-Shanghai1/2), Guangzhou (CN South-Guangzhou), Shenzhen (CN South-Shenzhen), Guiyang (CN Southwest-Guiyang), Qingdao (CN East-Qingdao), Ulanqab (CN North-Ulanqab1/11), Wuhu (CN East2), Hohhot/Helin'geer (CN North3 / cn-north-12). Sources: Huawei official regions page + Direct Connect documentation + OBS regions doc. Excluded: CN South-Guangzhou-InvitationOnly. Wuhu = Huawei Cloud's CN East2 region; Horinger = CN North3 region, built as "same-city three centers" (three availability zones: West, South, North).

**AI buildout — CONFIRMED total, PUBLIC-REPORT power figures: 34 live general-access cloud regions across 5 providers** (Item 4 above: AWS 2 + Azure 4 + Alibaba 11 + Tencent 8 + Huawei 9). Large AI campuses: Huawei Wuhu ~256 MW facility / 197 MW IT, 5 buildings operating, Nov 1, 2026; Huawei Horinger ~212 MW facility est. — with a flagged inconsistency between Epoch-derived figures (~170 MW IT on one page vs ~184 MW IT on another). Planned peaks (Wuhu 589 MW Dec 2027; Horinger 439 MW Feb 2028) are Epoch *projections*, not facts.

### B9. 2026 movement — CONFIRMED unless noted

- **Asia Link Cable (ALC) landed Hong Kong, 14 May 2026** — first international cable to land in China in the 15th Five-Year Plan period. China Telecom largest investor and project leader; landed at the newly built Chung Hom Kok station, China Telecom's first self-built landing station outside mainland China. ~6,100–6,200 km (submarinecablemap lists 7,200 km including branches — variance noted); Hong Kong–Singapore trunk with branches to Hainan, Philippines, Vietnam, Brunei, Malaysia; marketed as the AI-era corridor. Design capacity >325 Tbps (Light Reading / China Telecom Americas) / ~338 Tbps (TechDirectory: 13 fibre pairs × 26 Tbps). Full commercial operation expected late 2026/early 2027 (RFS Q1 2027 per submarinecablemap; "Live in December 2026" per trade press). Sources: industry press + ChinaTechNews + trade reporting; anchored on the operator-primary source (China Telecom Global announcement) + DCD + Light Reading + TechDirectory. **Scope note:** the May 2026 event was the Hong Kong landing only.
- **SEA-H2X commercially launched, 22 Jul 2026** — China Mobile-led and largest investor, and NOC operator. ~5,746 km, >200 Tbps design capacity, >100 Tbps secured at commissioning; Hainan–Hong Kong–Philippines–Thailand–Singapore; framed as a 30ms low-latency compute-power circle for AI workloads. Ready-for-service 26 May 2026; Hong Kong landing Nov 2025; 8 fibre pairs; China Mobile built 4 trunk pairs + branches to Hainan, Philippines, Thailand. Sources: China Mobile announcement via PRNewswire (primary) + Light Reading + Submarine Networks + Telecom Review Asia.
- **ALC + SEA-H2X dual-landing, hot-backup** — the two cables together give Hong Kong–Hainan–Singapore millisecond-level automatic switching. The 99.999% reliability figure: attribution CONFIRMED (China Unicom's claim, two independent reports), figure itself UNPROVEN (Item 5 above).
- **PeeringDB snapshot current Nov 2026** — 13 IXPs listed for China with 3+ members; the new-type IXP program (SHIXP, NNIX, CNIX Qianhai) is the recent expansion beyond the original 3 national + 5 core gateways. Not new in 2026 itself, but the current picture.
- Not new: ADC ready for service end-2024; QUIC filtering from Apr 2024; Wallbleed patched Mar 2024; the Sep 2025 GFW file leak.

### B10. Adjacent context

- **Cloudflare China footprint:** 39 data centers across 35 mainland cities as of June 2025, via its JD Cloud partnership. Four state-owned ISPs dominate (Telecom, Mobile, CERNET, Unicom). Source: Cloudflare Q3 2025 whitepaper. Not in the survey; added as context on the IXP-adjacent layer.

---

## Part C — Still open / UNVERIFIED (explicit list)

1. **Full cross-letter per-city root-server table (letters A, D, F, I, J, K).** Only the national total (25 sites / 31 instances, Sep 2026) and the L-root per-city table (8 sites / 14 instances) are established. What would resolve it: per-operator maps (Verisign A/J, University of Maryland D, ISC F, Netnod I, RIPE NCC K) or a per-letter extraction of root-servers.org's underlying data. The root-servers.org front page as fetched is not usable (contradicts ICANN's operator data on Beijing).
2. **99.999% dual-landing reliability as a measured fact.** Attribution to China Unicom is CONFIRMED; the figure is an operator assertion with no independent measurement. What would resolve it: published availability/SLA data after ALC enters service (expected Q1 2027).
3. **Exact current membership of the new-type IXPs.** Capacities are CONFIRMED; membership is a dated snapshot that moves ±1 (CNIX 20 vs 19; SHIXP 19 vs 20 across two Nov 2026 snapshots). What would resolve it: a dated PeeringDB/ISOC Pulse snapshot taken at time of use — any figure must carry its date.
4. **.cn end-2026 dip to ~20.77M.** PUBLIC-REPORT (DomainIncite, single source). What would resolve it: CNNIC 57th Statistical Report.
5. **A separate China Telecom-owned Lingshui landing station (2024 claim).** UNPROVEN — single older report, never repeated in 2026 reporting; no 2026 source supports a second Lingshui station. What would resolve it: a Telecom-side or consortium statement naming a second Lingshui station, or an updated industry directory confirming only one.
6. **QUIC filtering current state.** PUBLIC-REPORT that inbound blocking eased (stopped at most vantage points 30 Sep 2024, everywhere 13 Mar 2025). What would resolve it: a fresh measurement study.
7. **Cause of the 20 Aug 2025 GFW outage (74 minutes, all HTTPS reset).** PUBLIC-REPORT, attributed to a likely misconfiguration or a new/misbehaving device. What would resolve it: an operator or authoritative technical post-mortem (unlikely to be published).
8. **Wuhu / Horinger power figures.** Epoch estimates with a small internal inconsistency (Horinger ~170 MW IT on one Epoch-derived page vs ~184 MW IT on another; Wuhu 256 MW facility / 197 MW IT). Planned peaks are projections, not facts. What would resolve it: operator-published figures.
9. **Complete current enumeration of cable landing stations.** Minimum 10 established; the full list rests on a single directory source (PUBLIC-REPORT). What would resolve it: an updated industry directory or CAICT publication.
10. **Per-city root counts for Hong Kong SAR.** Not in scope for the mainland register; noted for completeness — Hong Kong SAR separately: 7 sites / 12 instances, letters E, F, H, K, M (26 Sep 2026).

---

## Part D — Sources index and change log

**Source documents in this pipeline:**
- A3/A1 survey: `~/workspace/your_files/china-ecosystem-endpoints-a3a1.md`
- J12/J15/J3 verification: `~/workspace/your_files/china-endpoints-verify-j12-j15-j3.md`
- This ruling: `~/workspace/your_files/china-endpoints-canonical-baseline.md`

**Primary/operator sources relied on:** ICANN IMRS map + L-root activity reports + ICANN announcements; root-servers.org operator data (via tldlist.us compilation); Cloudflare whitepaper/blog; Microsoft docs (learn.microsoft.com, docs.azure.cn); amazonaws.cn; Alibaba Cloud documentation; Tencent Cloud documentation; Huawei Cloud documentation (regions, Direct Connect, OBS); China Telecom Global announcement; China Mobile PRNewswire release; China Unicom statement (via ThreatCluster, May 2026); CNNIC 56th Statistical Report; Mozilla Security Blog; NDSS 2025 (Wallbleed); GFW Report; MIIT announcements; APNIC registry records; TeleGeography Submarine Cable Map; SAP SOC 1 audit report; azurespeed.

**What I2 changed vs. the J12/J15/J3 verification:**
- East 3 city: PUBLIC-REPORT → CONFIRMED (Nantong, Jiangsu).
- ALC Lingshui owner: PUBLIC-REPORT → CONFIRMED (China Unicom's station); 2024 Telecom-station claim → UNPROVEN.
- "34 live general-access cloud regions": PUBLIC-REPORT → CONFIRMED (provider-primary arithmetic; composition corrected: Alibaba 11 not 12, Huawei 9 not 8 — total unchanged).
- L-root per-city: open → CONFIRMED (8 sites / 14 instances, ICANN live map).
- 99.999% claim: PUBLIC-REPORT → split verdict (attribution CONFIRMED, figure UNPROVEN).
- Huawei CN North3 city: Beijing (Epoch presentation table) → Helin'geer/Hohhot (Huawei's own docs) — correction.
- Alibaba composition: 12 incl. Zhongwei → 11 (no Zhongwei in current provider docs; Zhongwei is a Tencent region) — correction.
- Method note: root-servers.org front page is not usable for per-city totals (contradicts ICANN operator data on Beijing; lists only a subset of mainland sites).

**Bottom line (unchanged from survey + verification):** the ecosystem's choke points are stable and long-known — three national IXPs, three carriers' gateways, CNNIC's registry, and the Firewall's layered middleboxes — with the 2026 movement concentrated in new intra-Asia subsea capacity (ALC, SEA-H2X) aimed at AI-era compute, not in new gateways or new DNS architecture. Nothing in this ruling overturns that picture.

**Retention note:** this file is the canonical ruling for permanent retention in the Master Chronicle. Fold it in whole; do not edit the Chronicle from this pipeline. Any future change to a graded claim in this register requires a new dated ruling that names the old grade, the new grade, and the source that moved it.
