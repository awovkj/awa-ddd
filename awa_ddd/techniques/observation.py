"""Compatibility import for feature observations beside router/loader APIs."""
from ..domain.feature_observation import (
    SCHEMA,
    STATUSES,
    new_feature_observation,
    public_view,
    validate_feature_observation,
)

__all__ = [
    "SCHEMA", "STATUSES", "new_feature_observation", "public_view",
    "validate_feature_observation",
]
