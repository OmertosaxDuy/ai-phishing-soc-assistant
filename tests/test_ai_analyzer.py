import json
from unittest.mock import patch

import pytest
import requests

from core.ai_analyzer import AIAnalysisError, OLLAMA_MODEL, OLLAMA_URL, analyze_email
from core.risk_scoring import assess_email_risk


@pytest.fixture
def ollama_post():
    with patch("core.ai_analyzer.requests.Session") as session:
        yield session.return_value.__enter__.return_value.post


@pytest.fixture
def model_output():
    return {
        "verdict": "Suspicious",
        "confidence": "Medium",
        "summary": "The sender and Reply-To domains differ.",
        "evidence": ["R002"],
        "mitre_attack": [],
        "recommendations": ["Review the original message."],
        "requires_human_review": True,
    }


def set_reply(post, output, done_reason="stop"):
    response = post.return_value
    response.status_code = 200
    response.json.return_value = {
        "done": True,
        "done_reason": done_reason,
        "message": {"content": json.dumps(output)},
    }


def test_analyzes_with_local_ollama_and_preserves_invalid_status(
    ollama_post, model_output
):
    set_reply(ollama_post, model_output)
    email = {"from": "team@example.com", "reply_to": "desk@example.net"}
    vt_result = {"domain": "login.microsoft.example", "status": "invalid"}

    result = analyze_email(email, assess_email_risk(email), vt_result)

    assert result.model_dump() == model_output
    assert ollama_post.call_args.args == (OLLAMA_URL,)
    request = ollama_post.call_args.kwargs
    assert request["allow_redirects"] is False
    assert request["json"]["model"] == OLLAMA_MODEL
    user_prompt = json.loads(request["json"]["messages"][1]["content"])
    assert user_prompt["threat_intelligence"] == vt_result


def test_rejects_output_that_disables_human_review(ollama_post, model_output):
    model_output["requires_human_review"] = False
    set_reply(ollama_post, model_output)

    with pytest.raises(AIAnalysisError, match="did not match the schema"):
        analyze_email({}, assess_email_risk({}))


def test_rejects_truncated_output(ollama_post, model_output):
    set_reply(ollama_post, model_output, done_reason="length")

    with pytest.raises(AIAnalysisError, match="did not finish generating"):
        analyze_email({}, assess_email_risk({}))


def test_reports_ollama_timeout(ollama_post):
    ollama_post.side_effect = requests.Timeout

    with pytest.raises(AIAnalysisError, match="timed out"):
        analyze_email({}, assess_email_risk({}))


def test_removes_only_virustotal_recommendations_that_mention_reserved_domains(
    ollama_post, model_output
):
    model_output["recommendations"] = [
        "Check VirusTotal for LOGIN-CHECK.example.",
        "Review login-check.example as a piece of email evidence.",
        "Check VirusTotal for sender.example.org.",
    ]
    set_reply(ollama_post, model_output)

    result = analyze_email({}, assess_email_risk({}))

    assert result.recommendations == model_output["recommendations"][1:]
