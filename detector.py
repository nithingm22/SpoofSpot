import unicodedata
from urllib.parse import urlsplit
import idna

def analyze_characters(text):
    results = []

    for char in text:
        results.append({
            "Character": char,
            "Unicode": f"U+{ord(char):04X}",
            "Name": unicodedata.name(char, "Unknown")
        })

    return results
def detect_non_ascii(text):
    suspicious = []

    for char in text:
        if not char.isascii():
            suspicious.append(char)

    return suspicious
def detect_scripts(text):
    scripts = set()

    for char in text:
        name = unicodedata.name(char, "")

        if char.isalpha():
            for script in [
                "LATIN", "CYRILLIC", "GREEK",
                "TAMIL", "DEVANAGARI", "ARABIC"
            ]:
                if name.startswith(script):
                    scripts.add(script)
                    break

    return sorted(scripts)
def detect_invisible(text):
    invisible = []

    hidden_chars = [
        "\u200B", "\u200C", "\u200D",
        "\u2060", "\uFEFF"
    ]

    for char in text:
        if char in hidden_chars:
            invisible.append(
                unicodedata.name(char, "Unknown")
            )

    return invisible
def extract_domain(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        return parsed.hostname or ""

    except ValueError:
        return ""

def analyze_punycode(domain):
    try:
        ascii_domain = idna.encode(
            domain, uts46=True
        ).decode("ascii")

        unicode_domain = idna.decode(ascii_domain)

        return {
            "ascii": ascii_domain,
            "unicode": unicode_domain,
            "valid": True
        }

    except idna.IDNAError:
        return {
            "ascii": "",
            "unicode": domain,
            "valid": False
        }
LOOKALIKES = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043E": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u0456": "i",
    "\u03BF": "o",
    "\u03B1": "a"
}
def detect_lookalikes(domain):
    findings = []

    for position, char in enumerate(domain):

        if char in LOOKALIKES:

            findings.append({
                "Position": position + 1,
                "Character": char,
                "Resembles": LOOKALIKES[char],
                "Unicode": f"U+{ord(char):04X}",
                "Name": unicodedata.name(char, "Unknown")
            })

    return findings
def detect_mixed_labels(domain):
    findings = []

    for label in domain.split("."):

        scripts = detect_scripts(label)

        if len(scripts) > 1:
            findings.append({
                "Label": label,
                "Scripts": ", ".join(scripts)
            })

    return findings
def calculate_risk(domain, valid, invisible):

    reasons = []
    level = "No current indicators"

    if not valid:
        return {
            "level": "Unable to assess",
            "reasons": ["Invalid or unsupported domain."]
        }

    for label in domain.split("."):

        scripts = detect_scripts(label)
        lookalikes = detect_lookalikes(label)

        if len(scripts) > 1 and lookalikes:
            level = "High concern"
            reasons.append(
                "Mixed scripts and lookalikes in the same label."
            )

        elif len(scripts) > 1:
            if level != "High concern":
                level = "Review"

            reasons.append("Multiple scripts detected.")

        elif lookalikes:
            if level != "High concern":
                level = "Review"

            reasons.append("Potential lookalike characters.")

    if invisible:
        if level != "High concern":
            level = "Review"

        reasons.append("Invisible characters detected.")

    return {
        "level": level,
        "reasons": list(dict.fromkeys(reasons))
    }