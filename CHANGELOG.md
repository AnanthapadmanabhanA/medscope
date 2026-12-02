# Changelog

All notable changes to this project are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project aims to
follow [Semantic Versioning](https://semver.org/).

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
