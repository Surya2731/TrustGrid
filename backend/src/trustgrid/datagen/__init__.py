"""Seeded synthetic data and scenario generator (FND-10).

The same seed always gives the same dataset: every random choice comes from one
``random.Random(seed)``, every id is derived from it, and time starts at a fixed date, never the
wall clock. Everything generated is flagged ``synthetic=True``.

    python -m trustgrid.datagen --seed 42 --profile medium --scenario SC-01 --out sc01.json
    python -m trustgrid.datagen --seed 42 --load          # store into the local database
"""

from trustgrid.datagen.cli import main
from trustgrid.datagen.generator import PROFILES, SCENARIOS, Dataset, ProfileSpec, generate
from trustgrid.datagen.loader import load_into_database

__all__ = [
    "PROFILES",
    "SCENARIOS",
    "Dataset",
    "ProfileSpec",
    "generate",
    "load_into_database",
    "main",
]
