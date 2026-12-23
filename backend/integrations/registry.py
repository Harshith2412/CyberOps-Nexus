"""Integration manifest loader: every integration carries an explicit verification class."""
from __future__ import annotations

from pathlib import Path

import yaml

from backend.common.util import ROOT
from backend.normalization.schema import VERIFICATION_CLASSES


def load_manifest(path: Path | None = None) -> list[dict]:
    doc = yaml.safe_load((path or ROOT / "integrations" / "manifest.yaml").read_text())
    out = []
    for item in doc["integrations"]:
        rec = {**doc["defaults"], **item}
        if rec["verification_class"] not in VERIFICATION_CLASSES:
            raise ValueError(f"{rec['name']}: invalid verification class {rec['verification_class']}")
        out.append(rec)
    return out
