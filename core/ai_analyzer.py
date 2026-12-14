import requests
from pydantic import ValidationError

from core.ai_prompts import SYSTEM_PROMPT, build_user_prompt
from core.ai_schemas import AIInvestigationResult
from core.threat_intel import mentions_reserved_domain


OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = "qwen3:4b"


class AIAnalysisError(RuntimeError):
    """A local AI analysis could not produce a validated result."""


def analyze_email(
    email_data: dict,
    assessment: dict,
    threat_intel: dict | list[dict] | None = None,
) -> AIInvestigationResult:
    """Analyze selected email evidence with local Ollama."""
    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": build_user_prompt(email_data, assessment, threat_intel),
            },
        ],
        "stream": False,
        "think": False,
        "format": AIInvestigationResult.model_json_schema(),
        "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 512},
    }

    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(
                OLLAMA_URL, json=payload, timeout=(5, 90), allow_redirects=False
            )
    except requests.Timeout:
        raise AIAnalysisError("Ollama timed out.") from None
    except requests.RequestException:
        raise AIAnalysisError("Could not connect to local Ollama.") from None

    if response.status_code == 404:
        raise AIAnalysisError(f"Ollama could not find model {OLLAMA_MODEL}.")
    if response.status_code != 200:
        raise AIAnalysisError(f"Ollama returned HTTP {response.status_code}.")

    try:
        data = response.json()
    except ValueError:
        raise AIAnalysisError("Ollama returned an invalid API response.") from None

    if not isinstance(data, dict):
        raise AIAnalysisError("Ollama returned an invalid API response.")
    if data.get("done") is not True or data.get("done_reason") != "stop":
        raise AIAnalysisError("Ollama did not finish generating the analysis.")

    message = data.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str) or not content.strip():
        raise AIAnalysisError("Ollama returned an empty analysis.")

    try:
        result = AIInvestigationResult.model_validate_json(content)
    except ValidationError:
        raise AIAnalysisError("Ollama analysis did not match the schema.") from None

    result.recommendations = [
        recommendation for recommendation in result.recommendations
        if not (
            "virustotal" in recommendation.casefold()
            and mentions_reserved_domain(recommendation)
        )
    ]
    return result
