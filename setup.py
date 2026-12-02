from setuptools import find_packages, setup

setup(
    name="medscope",
    version="0.2.0",
    description="Read-only medical-protocol fingerprint -> CVE recon "
                "(FHIR, DICOMweb, DICOM DIMSE).",
    author="Ananthapadmanabhan A",
    license="MIT",
    packages=find_packages(exclude=("tests",)),
    include_package_data=True,
    package_data={"medscope": ["data/*.yaml"]},
    python_requires=">=3.10",
    install_requires=["httpx>=0.24", "PyYAML>=6.0", "packaging>=21.0"],
    extras_require={"dicom": ["pynetdicom>=2.0", "pydicom>=2.3"]},
    entry_points={"console_scripts": ["medscope=medscope.cli:main"]},
)
