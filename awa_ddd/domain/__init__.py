"""AWA-DDD 2.0 domain entities."""
from .campaign import new_campaign, public_view as campaign_view
from .coverage_claim import DIMENSIONS, make_claim
from .finding import new_finding, summary as finding_summary
from .feature_observation import new_feature_observation, public_view as feature_observation_view
from .gap import new_capability_gap, new_gap
from .hypothesis import FAMILIES, new_hypothesis, public_view as hypothesis_view
from .known_case import TRACKS, new_known_case, public_view as known_case_view
from .technique import (
    SCHEMA as TECHNIQUE_PACK_SCHEMA,
    evidence_card,
    legacy_family_projections,
    legacy_projection,
    validate_pack,
)
from .receipt import (
    new_applicability_receipt,
    new_dependency,
    new_frontier_receipt,
    new_proof_receipt,
)
from .review import new_review_contract, validate_cross_role
from .taxonomy import FAMILIES, FAMILY_LABELS, PROOF_CHANNELS, V1_FAMILIES
from .test_recipe import new_recipe, public_view as recipe_view
from .test_run import new_run
from .universe import new_universe, summary as universe_summary

__all__ = [
    "DIMENSIONS", "FAMILIES", "FAMILY_LABELS", "PROOF_CHANNELS", "TRACKS", "V1_FAMILIES",
    "TECHNIQUE_PACK_SCHEMA", "campaign_view", "evidence_card", "feature_observation_view",
    "finding_summary", "legacy_family_projections", "legacy_projection",
    "hypothesis_view", "known_case_view", "make_claim", "new_campaign", "new_finding",
    "new_applicability_receipt", "new_dependency", "new_feature_observation",
    "new_capability_gap", "new_frontier_receipt", "new_gap",
    "new_hypothesis", "new_known_case", "new_proof_receipt", "new_recipe", "new_review_contract",
    "new_run", "new_universe", "recipe_view", "universe_summary", "validate_cross_role",
    "validate_pack",
]
