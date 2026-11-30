"""Scanner for data that must never appear in demo data (NFR-07).

- **IBANs**: two letters, two check digits, 11 to 30 alphanumerics, valid ISO 13616
  checksum (mod 97 == 1). Case-insensitive, spaces allowed.
- **Payment card numbers**: 12 to 19 digits (spaces or dashes allowed) not glued to
  letters, with a card scheme prefix (Visa, Mastercard, Amex, Discover, JCB, Diners,
  Maestro, UnionPay) and a valid Luhn check digit.
- **AHV numbers** (Swiss social security, ``756.xxxx.xxxx.xx``): any 13-digit number that
  starts with 756, with or without separators, whether or not its check digit is valid.
- **IP addresses**: every IPv4 address or network must lie in a documentation range
  (RFC 5737) or be the "any" network ``0.0.0.0/0``.
- **Domains**: every mail address must use a ``.example`` domain, and no host name may
  end in a real top-level domain.
"""

import ipaddress
import re

_IBAN = re.compile(r"(?<![A-Z0-9])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30})(?![A-Z0-9])")
_CARD = re.compile(r"(?<![\w-])(\d(?:[ -]?\d){11,18})(?![\w-])")
_AHV = re.compile(r"(?<!\d)(756[ .-]?\d{4}[ .-]?\d{4}[ .-]?\d{2})(?!\d)")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
_MAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_HOST = re.compile(r"(?<![\w.@-])((?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,}))(?![\w-])")

DOCUMENTATION_NETWORKS = tuple(
    ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
REAL_TLDS = frozenset(
    {
        "com", "net", "org", "info", "biz", "io", "co", "app", "dev", "cloud",
        "ch", "li", "de", "at", "fr", "it", "eu", "uk", "nl", "lu", "be", "es", "us",
        "swiss", "zuerich", "bank", "finance",
    }
)  # fmt: skip  # a word list, several per line


def iban_checksum_ok(candidate: str) -> bool:
    compact = candidate.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


def find_ibans(text: str) -> list[str]:
    """A match may run into the next word ("CH.. TODAY"), so shorter prefixes count too."""
    found: list[str] = []
    for match in _IBAN.findall(text.upper()):
        tokens = match.split(" ")
        for end in range(len(tokens), 0, -1):
            candidate = " ".join(tokens[:end])
            if iban_checksum_ok(candidate):
                found.append(candidate)
                break
    return found


def luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def card_scheme(digits: str) -> str | None:
    length = len(digits)
    two, three, four = (int(digits[:n]) for n in (2, 3, 4))
    if digits[0] == "4" and length in {13, 16, 19}:
        return "visa"
    if length == 16 and (51 <= two <= 55 or 2221 <= four <= 2720):
        return "mastercard"
    if length == 15 and two in {34, 37}:
        return "amex"
    if 16 <= length <= 19 and (four == 6011 or two == 65 or 644 <= three <= 649):
        return "discover"
    if 16 <= length <= 19 and 3528 <= four <= 3589:
        return "jcb"
    if length == 14 and (two in {36, 38} or 300 <= three <= 305):
        return "diners"
    if 16 <= length <= 19 and two == 62:
        return "unionpay"
    if 12 <= length <= 19 and (two == 50 or 56 <= two <= 69):
        return "maestro"
    return None


def find_card_numbers(text: str) -> list[str]:
    found: list[str] = []
    for match in _CARD.findall(text):
        digits = re.sub(r"[ -]", "", match)
        if 12 <= len(digits) <= 19 and card_scheme(digits) and luhn_ok(digits):
            found.append(match)
    return found


def find_ahv_numbers(text: str) -> list[str]:
    return list(_AHV.findall(text))


def find_non_documentation_ips(text: str) -> list[str]:
    """A dotted quad with a part above 255 (a version string) is no address and is skipped."""
    found: list[str] = []
    for address, prefix in _IPV4.findall(text):
        try:
            network = ipaddress.IPv4Network(f"{address}/{prefix or 32}", strict=False)
        except ValueError:
            continue
        if str(network) == "0.0.0.0/0":
            continue
        if not any(network.subnet_of(doc) for doc in DOCUMENTATION_NETWORKS):
            found.append(f"{address}/{prefix}" if prefix else address)
    return found


def find_real_domains(text: str) -> list[str]:
    found = [d for d in _MAIL.findall(text) if not d.lower().endswith(".example")]
    found += [
        host
        for host, tld in _HOST.findall(text)
        if tld.lower() in REAL_TLDS and not host.lower().endswith(".example")
    ]
    return found


def scan(text: str) -> dict[str, list[str]]:
    """Every finding by category; empty lists mean clean."""
    return {
        "iban": find_ibans(text),
        "card": find_card_numbers(text),
        "ahv": find_ahv_numbers(text),
        "ip": find_non_documentation_ips(text),
        "domain": find_real_domains(text),
    }


def scan_sensitive_numbers(text: str) -> dict[str, list[str]]:
    """IBAN, card and AHV numbers only (for source code, where dotted names abound)."""
    return {
        "iban": find_ibans(text),
        "card": find_card_numbers(text),
        "ahv": find_ahv_numbers(text),
    }
