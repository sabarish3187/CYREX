"""
Generates realistic but fake replacement values.
Used by anonymizer to replace real evidence data with convincing mocks.
All generated values are clearly fake (192.0.2.x = TEST-NET, fake domains, etc.)
"""
import random
import hashlib
import string
from datetime import datetime, timedelta


def fake_ipv4() -> str:
    """Returns a TEST-NET IP (RFC 5737 — guaranteed non-routable)."""
    return f"192.0.2.{random.randint(1, 254)}"


def fake_ipv6() -> str:
    return "2001:db8::" + ":".join(f"{random.randint(0,65535):04x}" for _ in range(4))


def fake_domain() -> str:
    names = ["testserver", "mockhost", "analyzenode", "samplesite", "evidencehost"]
    tlds = [".example.com", ".test.local", ".invalid"]
    return random.choice(names) + str(random.randint(1, 99)) + random.choice(tlds)


def fake_username() -> str:
    prefixes = ["user", "admin", "operator", "analyst", "staff"]
    return random.choice(prefixes) + str(random.randint(100, 999))


def fake_hostname() -> str:
    prefixes = ["WORKSTATION", "SERVER", "NODE", "HOST", "MACHINE"]
    return random.choice(prefixes) + f"-{random.randint(10,99)}"


def fake_md5() -> str:
    return hashlib.md5(str(random.random()).encode()).hexdigest()


def fake_sha256() -> str:
    return hashlib.sha256(str(random.random()).encode()).hexdigest()


def fake_sha1() -> str:
    return hashlib.sha1(str(random.random()).encode()).hexdigest()


def fake_email() -> str:
    users = ["user", "contact", "info", "admin", "test"]
    return f"{random.choice(users)}{random.randint(1,99)}@example.invalid"


def fake_file_path_windows() -> str:
    dirs = ["Documents", "Downloads", "AppData", "Temp", "System32"]
    files = ["report.docx", "data.xlsx", "config.ini", "setup.exe", "log.txt"]
    user = fake_username()
    d = random.choice(dirs)
    f = random.choice(files)
    return f"C:\\Users\\{user}\\{d}\\{f}"


def fake_file_path_linux() -> str:
    dirs = ["/home", "/var/log", "/tmp", "/etc", "/opt"]
    files = ["auth.log", "syslog", "config.conf", "data.db", "script.sh"]
    return f"{random.choice(dirs)}/{fake_username()}/{random.choice(files)}"


def fake_mac_address() -> str:
    # Use locally administered MAC (bit 1 of first octet = 1, ensures fake)
    parts = [f"{random.randint(0,255) | 0x02:02x}"] + [
        f"{random.randint(0,255):02x}" for _ in range(5)
    ]
    return ":".join(parts)


def fake_timestamp_near(original: str = None) -> str:
    """Returns a realistic-looking but shifted timestamp."""
    base = datetime(2024, 1, 1, 0, 0, 0)
    offset = timedelta(
        days=random.randint(0, 30),
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
        seconds=random.randint(0, 59)
    )
    return (base + offset).strftime("%b %d %H:%M:%S")


def fake_port() -> int:
    return random.choice([22, 80, 443, 8080, 3389, 5432, 3306, 6379, 27017])
