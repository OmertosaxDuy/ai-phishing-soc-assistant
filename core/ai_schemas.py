from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator


Verdict = Literal["Phishing", "Suspicious", "Likely Benign", "Inconclusive"]
Confidence = Literal["Low", "Medium", "High"]

NonEmptyText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1)
]
TechniqueID = Annotated[
    str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")
]


class AIInvestigationResult(BaseModel):
    """Validated output for an AI-assisted phishing investigation."""

    model_config = ConfigDict(extra="forbid", strict=True)

    verdict: Verdict
    confidence: Confidence
    summary: NonEmptyText
    evidence: list[NonEmptyText]
    mitre_attack: list[TechniqueID]
    recommendations: list[NonEmptyText]
    requires_human_review: Literal[True]

    @field_validator("requires_human_review", mode="before")
    @classmethod
    def require_human_review(cls, value: object) -> object:
        if value is not True:
            raise ValueError("requires_human_review must be true")
        return value