# Publishing medscope to PyPI

The import package is `medscope`; the **PyPI distribution name is
`medscope-recon`** (the name `medscope` is taken on PyPI by an unrelated
medical-visualization package). Users install with `pip install medscope-recon`
and still `import medscope` / run `medscope`.

## Build

```bash
python3 -m pip install --upgrade build twine
python3 -m build            # writes dist/medscope_recon-<version>-py3-none-any.whl and .tar.gz
python3 -m twine check dist/*
```

## Publish

Use an API token from your PyPI account (set it as `__token__` / the token
value). Test on TestPyPI first:

```bash
python3 -m twine upload --repository testpypi dist/*
# verify, then the real index:
python3 -m twine upload dist/*
```

Do **not** hardcode the token in the repo or CI config; use a PyPI "API token"
and your own secret store. The version is read from `medscope/version.py`
(`__version__`), so bump that before building a new release.

## Notes

- `pynetdicom`/`pydicom` are the optional `[dicom]` extra (needed only for the
  live DIMSE probe), so the base install stays light.
- `medscope/data/*.yaml` ships inside the wheel (declared as package data), so
  the signature and advisory databases are available after a plain install.
