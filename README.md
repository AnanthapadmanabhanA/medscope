# medscope

Read-only **medical-protocol fingerprint → CVE** recon.

Point it at a medical service; it identifies the **product and version** and
reports the **known CVEs** for that build — each one verified against a primary
source, and reported conservatively so it doesn't cry wolf.

Think *httpx / Wappalyzer for medical protocols*. medscope is the recon sibling
to [wadoscope](https://github.com/AnanthapadmanabhanA/wadoscope) (the DICOMweb
*attack* tool); this is the cross-protocol *fingerprint* tool.

> **Read-only by design.** medscope only reads what a service already advertises
> (e.g. a FHIR `CapabilityStatement`). It never writes, stores, or exploits. Use
> it only against systems you are authorized to test.

## Status

- **FHIR** — fingerprint via `/metadata` CapabilityStatement. ✅
- **DICOMweb / PACS** — Orthanc `GET /system` (exact version; also the
  CVE-2025-0896 surface) with a generic `Server`-header fallback. ✅
- **DICOM DIMSE** — A-ASSOCIATE Implementation Class UID / Version Name. Planned.

See [`DESIGN.md`](DESIGN.md) for the full v1 scope and build order.

## Install

```bash
pip install -e .
```

## Use

```bash
# fingerprint a FHIR server via its /metadata CapabilityStatement
medscope fhir https://fhir.example.org/fhir

# fingerprint a DICOMweb / PACS server (Orthanc /system, then Server header)
medscope dicomweb http://pacs.example.org:8042

# several targets, JSON output, skip TLS verification (lab use)
medscope fhir https://a/fhir https://b/fhir --json --insecure
```

Example output:

```
Target:  https://fhir.example.org/fhir
  protocol : fhir
  product  : hapi-fhir  (confirmed)
  version  : 5.3.0   [name='HAPI FHIR']
  details  : fhirVersion=4.0.1, resourceType=CapabilityStatement
  CVEs     :
    [AFFECTED] CVE-2021-32053  (MEDIUM)
               version 5.3.0 satisfies <5.4.0
               https://nvd.nist.gov/vuln/detail/CVE-2021-32053
```

Exit code is `2` when at least one **confirmed-affected** CVE is found, else `0`
(so it drops into CI / scripts cleanly).

## How it reports — the honest part

medscope **identifies broadly but asserts narrowly**:

- `AFFECTED` — the reported version provably falls in the advisory's affected
  range.
- `REVIEW` — the product is known but the version is missing, non-standard, or
  the advisory has no machine-readable range. medscope will **not** guess; it
  tells you to confirm.
- product identified but **no advisories recorded** → it says so and points you
  to NVD, rather than implying the service is clean.

Every advisory in [`medscope/data/advisories.yaml`](medscope/data/advisories.yaml)
is verified against a primary source (NVD / MITRE / OSV / GHSA / vendor / CISA)
and carries that URL. CVEs that live in a transitive *library* whose version
differs from the reported *server* version are deliberately excluded — mapping
them to a server fingerprint would be a false positive.

## Try it locally

```bash
# FHIR — terminal 1
MEDSCOPE_MOCK=hapi-vuln python3 lab/mock_fhir.py 8080
# terminal 2
medscope fhir http://127.0.0.1:8080

# DICOMweb — terminal 1
MEDSCOPE_MOCK=orthanc-vuln python3 lab/mock_dicomweb.py 8042
# terminal 2
medscope dicomweb http://127.0.0.1:8042
```

`MEDSCOPE_MOCK` profiles — FHIR: `hapi-vuln`, `hapi-patched`, `firely`,
`unknown`; DICOMweb: `orthanc-vuln`, `orthanc-patched`, `secured`.

## Tests

```bash
pip install -e . pytest
pytest -q
```

## License

MIT © Ananthapadmanabhan A
