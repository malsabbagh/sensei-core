"""Black-box E2E activation conformance package (EN-05..EN-08)."""

from .contract import (
    BOUNDARY_MUTATIONS,
    CASE_MODES,
    CASES,
    DISTRIBUTIONS,
    EFFECT_COUNTERS,
    INDEPENDENT_GATE_KEYS,
    INPUT_SCHEMA,
    INSTALL_CHECK_NAMES,
    MANIFEST_SCHEMA,
    PRODUCTS,
    VERIFIED_SAFE_TRANSPORTS,
    ActivationValidationError,
    canonical_digest,
    parse_campaign_bytes,
    read_campaign_file,
)
from .controls import build_synthetic_campaign, run_negative_controls
from .evaluate import evaluate_campaign, finalize_manifest
from .render import render_markdown_summary

__all__ = [
    "BOUNDARY_MUTATIONS",
    "CASES",
    "CASE_MODES",
    "DISTRIBUTIONS",
    "EFFECT_COUNTERS",
    "INDEPENDENT_GATE_KEYS",
    "INPUT_SCHEMA",
    "INSTALL_CHECK_NAMES",
    "MANIFEST_SCHEMA",
    "PRODUCTS",
    "VERIFIED_SAFE_TRANSPORTS",
    "ActivationValidationError",
    "build_synthetic_campaign",
    "canonical_digest",
    "evaluate_campaign",
    "finalize_manifest",
    "parse_campaign_bytes",
    "read_campaign_file",
    "render_markdown_summary",
    "run_negative_controls",
]
