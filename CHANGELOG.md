# Changelog

All notable changes to this project are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project aims to
follow [Semantic Versioning](https://semver.org/).

## [0.6.0] - 2026-12-10

### Added
- **Exposure-posture layer** — on by default, read-only, alongside the
  fingerprint and CVEs. Turns "what is it + known CVEs" into "…and is it
  exposed", which is the finding that matters most in a medical pentest:
  - **FHIR** — reads the CapabilityStatement's declared `security` (SMART/OAuth
    vs none), probes `/.well-known/smart-configuration`, and runs an
    **unauthenticated `Patient` count query** (`_summary=count`, so a count only
    — never any records/PHI).
  - **DICOMweb** — surfaces Orthanc `IsHttpServerSecure=false` and tests whether
    **QIDO `/studies` is reachable unauthenticated** (reachability + study count
    only, patient identifiers never read out).
  - **DICOM DIMSE** — **capability enumeration**: one association offering
    Storage/Query/Retrieve SOP classes reveals which operations the SCP accepts
    (C-STORE / C-FIND / C-MOVE), plus a **promiscuous called-AE** check (accepts
    an arbitrary AE title → no whitelisting). Association-only; nothing is stored
    or queried.
  - **HL7 v2** — flags that the MLLP listener accepted and replied to an
    unauthenticated message.
- Posture findings render in a colour-coded `Posture:` section (EXPOSED by
  severity / `ok` / info) and in JSON; the run summary gains an `exposed` count.
- `--no-posture` to skip the posture checks (fingerprint only).
- Mock labs extended with posture scenarios (FHIR `secured`, DICOMweb QIDO,
  DIMSE Storage/Q-R contexts); 16 more tests (78 total).

### Safety
- Posture is strictly read-only and count-only: no records, images or PHI are
  retrieved or printed; DIMSE stays association-only.

## [0.5.0] - 2026-12-04

### Added
- **Terminal UI.** A coloured startup banner (gradient ANSI wordmark, tagline,
  protocol list, read-only warning) sibling to wadoscope's, plus colourised
  findings: severity-coded CVEs (CRITICAL/HIGH/MEDIUM), `AFFECTED` in red,
  `REVIEW` in amber, `ok` in green, product in blue, dim reasons/URLs.
- A one-line run summary across targets (`N targets · A affected · R review`).
- `--no-color` / `--no-banner` flags (on every subcommand), plus respect for the
  `NO_COLOR`, `MEDSCOPE_NO_COLOR` and `MEDSCOPE_NO_BANNER` environment variables.

### Behaviour
- Colour is applied only on an interactive TTY and uses 24-bit truecolour when
  advertised (falling back to xterm-256), so piped/redirected output (JSON, CSV,
  `| jq`) stays clean. The banner prints to stderr; results stay on stdout.
- No new runtime dependency (ANSI is emitted directly; `colorama` is used only if
  already installed, for Windows consoles).

## [0.4.1] - 2026-12-04

### Added
- More verified DCMTK advisories (all confirmed against MITRE/CISA, mapped to the
  version read from the DIMSE Implementation Version Name):
  - `CVE-2024-28130` — incorrect type conversion, arbitrary code execution via a
    crafted file (≤ 3.6.8, CVSS 7.5).
  - `CVE-2024-34508` — dcmnet NULL-pointer segfault via an invalid DIMSE message
    (< 3.6.9, CVSS 4.3).
  - `CVE-2025-2357` — dcmjpls JPEG-LS decoder memory corruption (3.6.9, CVSS 6.3).

### Notes
- Deliberately excluded: Mirth `CVE-2023-37679` (MITRE confirms only a single
  version and it overlaps the range already covered by CVE-2023-43208) and the
  2026 dcm4chee-arc advisories (that product isn't version-fingerprintable by
  medscope yet, so a mapping would be unverifiable). Identify broadly, assert
  narrowly.

## [0.4.0] - 2026-12-04

### Added
- **HL7 v2 module** (`medscope hl7`):
  - Pure parser reads the **SFT segment** (SFT-1 vendor / SFT-2 version / SFT-3
    product — explicit software identity) and, as a weaker fallback, **MSH-3**
    Sending Application. MSH-12 (HL7 version) is reported as context only.
  - Active MLLP probe sends a single **read-only QBP^Q11 query** (never an
    ADT/ORM/ORU that would create or update clinical data) and fingerprints the
    reply; a fully passive `--file` mode parses a captured message with no
    network at all.
  - Honest by design: without an SFT segment, identification yields a product
    hint and no version → `REVIEW`, never an asserted CVE.
- Verified advisory `CVE-2023-43208` (Mirth Connect / NextGen < 4.4.1,
  unauthenticated RCE, CVSS 9.8, CISA KEV — actively exploited).
- `lab/mock_hl7_mllp.py` (`mirth-vuln` / `mirth-patched` / `no-sft` profiles).
- 11 more tests (55 total): SFT and MSH-3 paths, MSH field-indexing, LF
  tolerance, the no-version `REVIEW` path, MLLP framing, and a guard asserting
  the probe query is never a clinical write.

### Notes
- HL7 identification is intentionally conservative; the SFT segment is the only
  reliable version source and is optional, so many targets yield `REVIEW`.

## [0.3.0] - 2026-12-04

### Added
- **DICOM DIMSE module** (`medscope dimse`) — the flagship fingerprint:
  establishes one read-only association (immediately released; no C-STORE, no
  query) and reads the Implementation Class UID (0002,0012) and Implementation
  Version Name (0002,0013) from the A-ASSOCIATE-AC, mapping them to a toolkit and
  version. Recognizes DCMTK, dcm4che, pynetdicom and pydicom via verified UID
  roots and version-name formats. Pure parser; pynetdicom only needed for the
  live probe (`pip install -e ".[dicom]"`).
- Verified DCMTK advisories: `CVE-2024-34509` (DCMTK < 3.6.9, segfault via an
  invalid DIMSE message, CVSS 5.3) and `CVE-2024-27628` (DCMTK 3.6.8 buffer
  overflow, CVSS 8.1).
- `lab/mock_dimse_scp.py` — a configurable Verification SCP
  (`dcmtk-vuln` / `dcmtk-patched` / `pynetdicom`) for a real-association demo.
- 11 more tests (44 total): UID-root and version-name parsing, name fallback,
  the "unparseable version → likely, never wrong" path, and end-to-end matching.

### Notes
- DIMSE fingerprints the underlying toolkit; products built on a toolkit (e.g.
  Orthanc on DCMTK) present its identifiers. Pair with `dicomweb` to name the
  product. With this module the DESIGN.md v1 scope is complete.

## [0.2.0] - 2026-12-02

### Added
- **DICOMweb / PACS module** (`medscope dicomweb`):
  - Orthanc fingerprint via `GET /system` — returns the exact server `Version`
    plus `ApiVersion` / `IsHttpServerSecure`; its reachability without
    credentials is itself the CVE-2025-0896 exposure, and `IsHttpServerSecure`
    is surfaced as a misconfiguration signal.
  - Generic `Server`-header fallback (`<product>/<version>`) for other servers,
    with a documented caveat that reverse proxies strip/replace the banner.
- Verified advisory: `CVE-2025-0896` (Orthanc < 1.5.8, missing auth by default,
  CWE-306, CVSS 9.8; CISA ICSMA-25-037-02).
- Zero-dependency mock DICOMweb server (`lab/mock_dicomweb.py`) with
  `orthanc-vuln` / `orthanc-patched` / `secured` profiles.
- 11 more tests (pure parsers, probe fallback, end-to-end advisory match).

## [0.1.0] - 2026-12-02

### Added
- Initial release: read-only medical-protocol fingerprint → CVE recon.
- **FHIR module** — fingerprints a server via its `/metadata`
  CapabilityStatement (`software.name` / `software.version` / `fhirVersion`),
  maps it to a normalized product, and reports verified CVEs.
- Conservative version-range matcher (`packaging` specifiers): asserts
  `AFFECTED` only when a parsed version provably satisfies a verified advisory
  range; everything else is `REVIEW` with an honest reason — no false positives.
- Data-driven `signatures.yaml` (name → product) and `advisories.yaml`
  (verified CVEs only, each with a primary-source URL). Seeded with
  `CVE-2021-32053` (HAPI FHIR JPA Server DoS, < 5.4.0).
- `medscope fhir` CLI with table and JSON output; exit code `2` when a
  confirmed-affected CVE is found.
- Zero-dependency mock FHIR server (`lab/mock_fhir.py`) for local demo/testing.
- Test suite (22 tests) covering the pure parser, the matcher, and the data
  layer — no network required.

### Planned
- DICOMweb module (reusing wadoscope's fingerprint).
- DICOM DIMSE module (A-ASSOCIATE Implementation Class UID / Version Name).
