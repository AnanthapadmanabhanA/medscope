#!/usr/bin/env bash
# Scripted medscope demo across all four protocols, run against the local mock
# labs. Used to record docs/demo.svg; also runnable on its own.
set -u
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PYTHONWARNINGS=ignore
HERE="$(cd "$(dirname "$0")" && pwd)"

MEDSCOPE_MOCK=hapi-vuln    python3 "$HERE/mock_fhir.py"      8080 >/dev/null 2>&1 &
MEDSCOPE_MOCK=orthanc-vuln python3 "$HERE/mock_dicomweb.py"  8042 >/dev/null 2>&1 &
MEDSCOPE_MOCK=dcmtk-vuln   python3 "$HERE/mock_dimse_scp.py" 11112 >/dev/null 2>&1 &
MEDSCOPE_MOCK=mirth-vuln   python3 "$HERE/mock_hl7_mllp.py"  2575 >/dev/null 2>&1 &
sleep 2

run() { printf '\n\033[1;32m$\033[0m \033[1m%s\033[0m\n' "$*"; sleep 0.6; "$@" 2>/dev/null; sleep 1.2; }

printf '\033[1;36m# medscope — read-only medical-protocol fingerprint -> CVE recon\033[0m\n'
sleep 0.8
run medscope fhir     http://127.0.0.1:8080
run medscope dicomweb http://127.0.0.1:8042
run medscope dimse    127.0.0.1:11112 --called-aet MEDSCOPE-LAB
run medscope hl7      127.0.0.1:2575
sleep 1
jobs -p | xargs -r kill 2>/dev/null
