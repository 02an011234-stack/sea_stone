from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path


ROOT = Path(__file__).parents[1]
WHEELHOUSE = ROOT / "wheelhouse"
EXPECTED_SHA256 = {
    "cffi-2.1.1-cp310-cp310-manylinux2014_x86_64.manylinux_2_17_x86_64.whl": (
        "194cffa889098ced9976c3fc6340305e43f6303657d298da55366907c05c22d6"
    ),
    "cryptography-41.0.7-cp37-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl": (
        "841df4caa01008bad253bce2a6f7b47f86dc9f08df4b433c404def869f590a15"
    ),
    "pycparser-3.11-py3-none-any.whl": (
        "51d5a8ba2be0bbe440b99d2112604c95bbbc3c2748a64260186c541e1729cd80"
    ),
    "tomli-2.5.0-py3-none-any.whl": (
        "32a7b79ac57a2e83670ce329ccf675798bc5a2094783a63676866b70503f2e2b"
    ),
}


def _metadata(archive: zipfile.ZipFile) -> str:
    metadata_name = next(
        name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
    )
    return archive.read(metadata_name).decode("utf-8")


def test_ubuntu22_python310_wheelhouse_is_complete_and_integrity_checked():
    wheels = {path.name: path for path in WHEELHOUSE.glob("*.whl")}
    assert set(wheels) == set(EXPECTED_SHA256)

    metadata: dict[str, str] = {}
    for name, path in wheels.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == EXPECTED_SHA256[name]
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None
            metadata[name] = _metadata(archive)

    cryptography_name = next(name for name in metadata if name.startswith("cryptography-"))
    cffi_name = next(name for name in metadata if name.startswith("cffi-"))
    assert "Requires-Dist: cffi" in metadata[cryptography_name]
    assert "Requires-Dist: pycparser" in metadata[cffi_name]


def test_binary_wheels_target_ubuntu22_x86_64_python310():
    names = set(EXPECTED_SHA256)
    assert any("cp37-abi3-manylinux_2_17_x86_64" in name for name in names)
    assert any("cp310-cp310-manylinux2014_x86_64" in name for name in names)
    assert "tomli-2.5.0-py3-none-any.whl" in names
    assert "pycparser-3.11-py3-none-any.whl" in names
