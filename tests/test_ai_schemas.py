import pytest
from pydantic import ValidationError

from core.ai_schemas import AIInvestigationResult


@pytest.fixture
def valid_result():
    return {
        "verdict": "Phishing",
        "confidence": "High",
        "summary": "The displayed link differs from its destination.",
        "evidence": ["R001 detected a hyperlink mismatch."],
        "mitre_attack": ["T1566.002"],
        "recommendations": ["Review the destination in an approved environment."],
        "requires_human_review": True,
    }


def test_accepts_valid_result(valid_result):
    result = AIInvestigationResult.model_validate(valid_result)
    assert result.model_dump() == valid_result


def test_rejects_unknown_verdict(valid_result):
    valid_result["verdict"] = "Clean"

    with pytest.raises(ValidationError, match="verdict"):
        AIInvestigationResult.model_validate(valid_result)


def test_rejects_unknown_confidence(valid_result):
    valid_result["confidence"] = "Certain"

    with pytest.raises(ValidationError, match="confidence"):
        AIInvestigationResult.model_validate(valid_result)


def test_rejects_blank_summary(valid_result):
    valid_result["summary"] = "   "

    with pytest.raises(ValidationError, match="summary"):
        AIInvestigationResult.model_validate(valid_result)


def test_rejects_invalid_mitre_id(valid_result):
    valid_result["mitre_attack"] = ["T1566.02"]

    with pytest.raises(ValidationError, match="mitre_attack"):
        AIInvestigationResult.model_validate(valid_result)


def test_rejects_false_human_review(valid_result):
    valid_result["requires_human_review"] = False

    with pytest.raises(ValidationError, match="requires_human_review"):
        AIInvestigationResult.model_validate(valid_result)


def test_rejects_number_as_human_review(valid_result):
    valid_result["requires_human_review"] = 1

    with pytest.raises(ValidationError, match="requires_human_review"):
        AIInvestigationResult.model_validate(valid_result)


def test_rejects_extra_field(valid_result):
    valid_result["unexpected"] = "extra model output"

    with pytest.raises(ValidationError, match="unexpected"):
        AIInvestigationResult.model_validate(valid_result)