"""Corporate rules mutator plugin for WaveBrute.

Fully documented sample plugin demonstrating enterprise-specific
password construction patterns (department codes, fiscal years,
company suffixes, mandatory complexity elements).

Load it with:

    auditor.load_mutator_plugin("examples/plugins/corporate_rules.py")

The mutator() function will be registered automatically and used by
all wordlist generation, attack simulations, and AI augmentation paths.

See leet.py and seasonal.py for other ready-to-use examples.
"""

from typing import List


def mutator(word: str) -> List[str]:
    """Apply corporate password construction rules to a base word.

    Common patterns observed in corporate environments:
      - Department prefixes/suffixes (HR, FIN, ENG, IT)
      - Fiscal year or quarter suffixes (2024, Q3, FY25)
      - Company name fragments or mandatory symbols
      - Case variations required by many corporate policies

    Args:
        word: Base word (often derived from SSID or company name).

    Returns:
        List of corporate-flavored password candidates (max 20).
    """
    if not word or not isinstance(word, str):
        return [word]

    results: List[str] = [word, word.upper(), word.lower(), word.capitalize()]

    depts = ["HR", "FIN", "ENG", "IT", "SALES", "OPS", "LEGAL"]
    years = ["2024", "2025", "FY24", "FY25", "Q1", "Q4"]
    symbols = ["!", "@", "#", "$", "2023!"]

    for dept in depts:
        results.append(dept + word)
        results.append(word + dept)
        results.append(dept.lower() + word.capitalize())

    for year in years:
        results.append(word + year)
        results.append(year + word)
        results.append(word + "_" + year)

    for sym in symbols:
        results.append(word + sym)
        if len(word) > 3:
            results.append(word[:4] + sym + word[-3:])

    # Add a few typical corporate "compliant" patterns
    results.extend(
        [
            word + "Admin2024",
            "Corp" + word.capitalize(),
            word.upper() + "2025!",
        ]
    )

    # Deduplicate while preserving first occurrence order
    seen = set()
    unique: List[str] = []
    for item in results:
        if item not in seen:
            seen.add(item)
            unique.append(item)

    return unique[:20]


# This plugin can be used as a starting point for organisation-specific
# rules (e.g. replace the dept/year lists with values from your own
# environment). All plugins are pure Python with no external dependencies
# and are safe to run on desktop, CI, and Android.
