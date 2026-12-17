"""Smart wordlist generation with mutators, plugins and AI augmentation.

The WordlistGenerator produces targeted password lists from an SSID by combining
common patterns, leetspeak, dates, and AI-driven suggestions from the bundled
TinyPasswordModel. It supports a plugin system where external .py files can
register additional mutator functions.

Duplicate removal is optimized with dict.fromkeys to preserve insertion order
while providing O(1) lookups.
"""

from __future__ import annotations

import importlib.util
import logging
from collections.abc import Callable
from pathlib import Path

from .utils import generate_ai_suggestions

logger = logging.getLogger(__name__)


class WordlistGenerator:
    """Generates context-aware wordlists for password simulations."""

    def __init__(self) -> None:
        self.mutators: list[Callable[[str], list[str]]] = []

    def register_mutator(self, mutator: Callable[[str], list[str]]) -> None:
        """Register a callable that returns variants of a base word."""
        if mutator not in self.mutators:
            self.mutators.append(mutator)

    def load_mutator_plugin(self, plugin_path: str) -> None:
        """Dynamically load a plugin .py file and register its mutators.

        Plugin files may define a `register` function that receives the
        register_mutator callable, or simply define top-level functions that
        accept a string and return a list of strings.
        """
        path = Path(plugin_path)
        if not path.exists() or path.suffix != ".py":
            return

        try:
            spec = importlib.util.spec_from_file_location(
                path.stem, str(path)
            )
            if spec is None or spec.loader is None:
                logger.warning("Could not load spec for %s", plugin_path)
                return
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            if hasattr(module, "register") and callable(module.register):
                module.register(self.register_mutator)
            else:
                # Auto-register callables that look like mutators
                for attr_name in dir(module):
                    if not attr_name.startswith("_"):
                        attr = getattr(module, attr_name)
                        if callable(attr) and attr_name not in ("register",):
                            self.register_mutator(attr)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to load mutator plugin %s: %s", plugin_path, exc)

    def from_ssid(self, ssid: str, size: int = 1500) -> list[str]:
        """Build a smart wordlist from SSID using built-in rules + mutators + AI."""
        if not ssid or not isinstance(ssid, str):
            ssid = "DefaultNet"

        bases = [
            ssid,
            ssid.lower(),
            ssid.upper(),
            ssid.replace(" ", ""),
            ssid.replace("-", ""),
            ssid.replace("_", ""),
            f"{ssid}123",
            f"{ssid}2024",
            f"{ssid}!",
            "password",
            "admin",
            "admin123",
            "letmein",
            "qwerty",
            ssid[:6],
        ]

        # AI powered suggestions
        ai_words = generate_ai_suggestions(ssid, num_predictions=min(30, size // 3))
        bases.extend(ai_words)

        mutated: list[str] = bases[:]
        # Apply registered mutators (including from plugins)
        for mutator in self.mutators:
            for word in bases[: min(30, len(bases))]:
                try:
                    variants = mutator(word)
                    if isinstance(variants, (list, tuple)):
                        mutated.extend(variants)
                    elif isinstance(variants, str):
                        mutated.append(variants)
                except Exception as exc:  # noqa: BLE001
                    # broad catch to keep generator robust; logged per S112
                    logger.debug(
                        "Mutator %s raised an error on '%s': %s",
                        getattr(mutator, "__name__", str(mutator)),
                        word,
                        exc,
                    )
                    continue

        # Efficient duplicate removal using a set (the optimized path)
        # dict.fromkeys preserves order (Python 3.7+)
        unique_words = list(dict.fromkeys(mutated))

        return unique_words[:size]

    def save(self, path: str, words: list[str] | None = None) -> None:
        """Write the generated wordlist to a text file (one word per line)."""
        output_path = Path(path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if words is None:
            words = self.from_ssid("Network", 1000)
        with output_path.open("w", encoding="utf-8") as f:
            for word in words:
                f.write(f"{word}\n")

    def __len__(self) -> int:
        """Return number of registered mutators."""
        return len(self.mutators)


_default_generator: WordlistGenerator = WordlistGenerator()


def register_mutator(mutator: Callable[[str], list[str]]) -> None:
    """Register a mutator to the default generator.

    Used by the public API and by plugins.
    """
    _default_generator.register_mutator(mutator)


def load_mutator_plugin(plugin_path: str) -> None:
    """Convenience wrapper that loads a plugin into the default generator."""
    _default_generator.load_mutator_plugin(plugin_path)
