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
- **DICOM DIMSE** — reads the Implementation Class UID (0002,0012) and
  Implementation Version Name (0002,0013) off a real A-ASSOCIATE. ✅
- **HL7 v2** — reads the SFT segment (vendor/version/product) and MSH-3 from an
  MLLP reply or a captured message. ✅

The v1 scope in [`DESIGN.md`](DESIGN.md) is complete. DIMSE identifies the
underlying **toolkit** (DCMTK, dcm4che, pynetdicom, pydicom) — products built on
a toolkit present its identifiers, so an Orthanc DIMSE endpoint reports DCMTK;
use the `dicomweb` module to name the product.

## Install

```bash
# from PyPI (distribution name is medscope-recon; you still import/run `medscope`)
pip install medscope-recon            # FHIR + DICOMweb + HL7 v2
pip install "medscope-recon[dicom]"   # also DICOM DIMSE (adds pynetdicom)

# or from a checkout, for development
pip install -e .
pip install -e ".[dicom]"
```

> The PyPI name is `medscope-recon` because `medscope` is taken there by an
> unrelated package; the import name and CLI are still `medscope`. See
> [`PUBLISHING.md`](PUBLISHING.md).

## Use

```bash
# fingerprint a FHIR server via its /metadata CapabilityStatement
medscope fhir https://fhir.example.org/fhir

# fingerprint a DICOMweb / PACS server (Orthanc /system, then Server header)
medscope dicomweb http://pacs.example.org:8042

# fingerprint a DICOM DIMSE SCP via the association (host:port, default 104)
medscope dimse pacs.example.org:11112 --called-aet STORESCP

# fingerprint an HL7 v2 interface: active MLLP query, or a captured message
medscope hl7 hl7.example.org:2575
medscope hl7 --file captured_message.hl7      # fully passive, no network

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

# DIMSE — terminal 1 (needs the [dicom] extra)
MEDSCOPE_MOCK=dcmtk-vuln python3 lab/mock_dimse_scp.py 11112
# terminal 2
medscope dimse 127.0.0.1:11112 --called-aet MEDSCOPE-LAB

# HL7 v2 — terminal 1
MEDSCOPE_MOCK=mirth-vuln python3 lab/mock_hl7_mllp.py 2575
# terminal 2
medscope hl7 127.0.0.1:2575
```

`MEDSCOPE_MOCK` profiles — FHIR: `hapi-vuln`, `hapi-patched`, `firely`,
`unknown`; DICOMweb: `orthanc-vuln`, `orthanc-patched`, `secured`;
DIMSE: `dcmtk-vuln`, `dcmtk-patched`, `pynetdicom`;
HL7: `mirth-vuln`, `mirth-patched`, `no-sft`.

## Tests

```bash
pip install -e . pytest
pytest -q
```

## License

MIT © Ananthapadmanabhan A
