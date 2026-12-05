import re
from pathlib import Path

SRC = Path(__file__).parents[1] / "src" / "cantata_vulnlab"
FORBIDDEN = re.compile(r"^\s*(import|from)\s+(socket|requests|httpx|urllib\.request|http\.client|ftplib|smtplib|"
                       r"telnetlib|paramiko|pickle|marshal|ctypes)\b|\bos\.system\(|\bPopen\(|\beval\(|\bexec\(|shell\s*=\s*True",
                       re.M)


def test_no_network_or_unsafe_primitives_in_package():
    bad = [f"{p.name}: {m.group(0).strip()}" for p in SRC.rglob("*.py") for m in FORBIDDEN.finditer(p.read_text())]
    assert bad == []


def test_subprocess_only_in_guarded_module():
    users = [p.name for p in SRC.rglob("*.py") if re.search(r"\bsubprocess\b", p.read_text())]
    assert users == ["guarded.py"]
