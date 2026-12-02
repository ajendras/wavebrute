"""Seasonal and date-based mutator plugin for WaveBrute.

Fully documented sample that adds calendar, holiday and seasonal
variations commonly seen in weak passwords.

Load with:

    auditor.load_mutator_plugin("examples/plugins/seasonal.py")

The mutator() function follows the standard signature and is
registered automatically by load_mutator_plugin(). It complements
the leet and corporate plugins also provided in this directory.
"""

from typing import List


def mutator(word: str) -> List[str]:
    """Generate seasonal, holiday and date-based password variations.

    Many users incorporate months, seasons, holidays or the current
    year into passwords. This plugin adds those patterns while
    keeping the output list small and focused.

    Args:
        word: Base word (typically derived from an SSID).

    Returns:
        List of seasonal/date variants (max 18 entries).
    """
    if not word or not isinstance(word, str):
        return [word]

    results: List[str] = [word, word.lower(), word.upper()]

    seasons = ["Spring", "Summer", "Autumn", "Winter", "Fall"]
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    holidays = ["Xmas", "Christmas", "Easter", "Halloween", "Thanksgiving"]
    years = ["2023", "2024", "2025", "23", "24", "25"]

    for season in seasons:
        results.append(word + season)
        results.append(season + word)
        results.append(word + season.lower())

    for month in months:
        results.append(word + month)
        results.append(month + word)

    for holiday in holidays:
        results.append(word + holiday)
        results.append(holiday + word)

    for year in years:
        results.append(word + year)
        results.append(word + "_" + year)
        if len(word) >= 4:
            results.append(word[:4] + year)

    # A few combined festive patterns
    results.extend(
        [
            word + "Summer2024",
            "Winter" + word.capitalize(),
            word + "Xmas!",
        ]
    )

    # Deduplicate preserving order
    seen = set()
    unique: List[str] = []
    for item in results:
        if item not in seen:
            seen.add(item)
            unique.append(item)

    return unique[:18]


# All three sample plugins (leet.py, corporate_rules.py, seasonal.py)
# are designed to be loaded together. They demonstrate different
# password-generation strategies while remaining lightweight and
# fully compatible with the existing WordlistGenerator and Auditor APIs.
