# medscope

<p align="center">
  <img src="docs/demo.svg" width="100%"
       alt="medscope fingerprinting FHIR, DICOMweb, DICOM DIMSE and HL7 v2 services to known CVEs">
</p>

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
- **Exposure posture** (all protocols, on by default) — beyond "what is it",
  medscope also reports **is it exposed**: unauthenticated FHIR queries, open
  DICOMweb QIDO, DICOM nodes that accept C-STORE/C-FIND or any AE title, and HL7
  listeners that answer unauthenticated. Read-only and count-only — it never
  retrieves or prints records or PHI. Turn it off with `--no-posture`.

The v1 scope in [`DESIGN.md`](DESIGN.md) is complete.

## What makes it different

Commercial healthcare-asset platforms fingerprint medical devices and map CVEs,
but there was no **open-source, offensive, cross-protocol** tool a pentester can
point at a single service to get *product → version → known CVEs*. medscope fills
that gap:

- **Cross-protocol.** One tool spans FHIR, DICOMweb, DICOM DIMSE and HL7 v2 — the
  services imaging archives, EHR interfaces and integration engines actually
  expose.
- **Active but read-only.** It queries the live service (or parses a captured
  message) rather than scanning firmware images.
- **Restraint-first.** It asserts a CVE only when a parsed version provably falls
  in a verified advisory's range; otherwise it says `REVIEW`. Every advisory is
  verified against a primary source. The aim is zero false positives — a medical
  pentest report full of maybe-vulns is worse than useless.

It's a tooling gap filled, not a new attack class, and it automates a step that is
otherwise done by hand in every PACS / medical-device engagement. DIMSE identifies the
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

Output is coloured on an interactive terminal (severity-coded findings, with a
startup banner) and plain when piped, so `--json` / `| jq` stay clean. Disable
with `--no-color` / `--no-banner`, or the `NO_COLOR` / `MEDSCOPE_NO_BANNER`
environment variables.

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

Or run the whole tour at once — it starts all four mock labs and scans them:

```bash
bash lab/demo_run.sh
```

<details>
<summary>Full output of <code>lab/demo_run.sh</code></summary>

```text
$ medscope fhir http://127.0.0.1:8080
Target:  http://127.0.0.1:8080
  protocol : fhir
  product  : hapi-fhir  (confirmed)
  version  : 5.3.0   [name='HAPI FHIR']
  details  : fhirVersion=4.0.1, resourceType=CapabilityStatement
  CVEs     :
    [AFFECTED] CVE-2021-32053  (MEDIUM)
               version 5.3.0 satisfies <5.4.0
               https://nvd.nist.gov/vuln/detail/CVE-2021-32053

$ medscope dicomweb http://127.0.0.1:8042
Target:  http://127.0.0.1:8042
  protocol : dicomweb
  product  : orthanc  (confirmed)
  version  : 1.5.7   [name='Orthanc']
  details  : apiVersion=23, httpServerSecure=False
  CVEs     :
    [AFFECTED] CVE-2025-0896  (CRITICAL)
               version 1.5.7 satisfies <1.5.8
               https://www.cisa.gov/news-events/ics-medical-advisories/icsma-25-037-02

$ medscope dimse 127.0.0.1:11112 --called-aet MEDSCOPE-LAB
Target:  127.0.0.1:11112
  protocol : dimse
  product  : dcmtk  (confirmed)
  version  : 3.6.8   [name='OFFIS_DCMTK_368']
  details  : implementationClassUid=1.2.276.0.7230010.3.0.3.6.8
  CVEs     :
    [AFFECTED] CVE-2024-27628  (HIGH)    version 3.6.8 satisfies ==3.6.8
    [AFFECTED] CVE-2024-28130  (HIGH)    version 3.6.8 satisfies <=3.6.8
    [AFFECTED] CVE-2024-34509  (MEDIUM)  version 3.6.8 satisfies <3.6.9
    [AFFECTED] CVE-2024-34508  (MEDIUM)  version 3.6.8 satisfies <3.6.9
    [ok      ] CVE-2025-2357  (MEDIUM)   version 3.6.8 is outside ==3.6.9

$ medscope hl7 127.0.0.1:2575
Target:  127.0.0.1:2575
  protocol : hl7v2
  product  : mirth-connect  (confirmed)
  version  : 4.4.0   [name='Mirth Connect']
  details  : hl7Version=2.5.1, sendingApp=MirthConnect, sftVendor=NextGen Healthcare, sftProduct=Mirth Connect
  CVEs     :
    [AFFECTED] CVE-2023-43208  (CRITICAL)  version 4.4.0 satisfies <4.4.1
```
</details>

## Tests

```bash
pip install -e . pytest
pytest -q
```

## License

MIT © Ananthapadmanabhan A
