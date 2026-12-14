
from unittest.mock import patch, Mock

from core.threat_intel import (
    check_domain,
    check_domain_batch,
    collect_domain_candidates,
    validate_domain
)


def test_valid_domain():
    assert validate_domain("google.com") is True


def test_invalid_sample_domain():
    assert validate_domain(
        "login-check.example"
    ) is False


def test_invalid_ip():
    assert validate_domain("192.0.2.10") is False


def test_missing_api_key():
    with patch.dict("os.environ", {}, clear=True):
        result = check_domain("google.com")

    assert result["status"] == "not_configured"


@patch("core.threat_intel.requests.get")
def test_domain_report(mock_get):
    response = Mock()

    response.status_code = 200
    response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 3,
                    "suspicious": 2,
                    "harmless": 60,
                    "undetected": 20
                }
            }
        }
    }

    mock_get.return_value = response

    result = check_domain(
        "google.com",
        api_key="fake-test-key"
    )

    assert result["status"] == "found"
    assert result["malicious"] == 3
    assert result["suspicious"] == 2


@patch("core.threat_intel.requests.get")
def test_rate_limit(mock_get):
    response = Mock()
    response.status_code = 429

    mock_get.return_value = response

    result = check_domain(
        "google.com",
        api_key="fake-test-key"
    )

    assert result["status"] == "rate_limited"


@patch("core.threat_intel.requests.get")
def test_unknown_domain(mock_get):
    response = Mock()
    response.status_code = 404

    mock_get.return_value = response

    result = check_domain(
        "google.com",
        api_key="fake-test-key"
    )

    assert result["status"] == "unknown"


@patch("core.threat_intel.requests.get")
def test_report_without_analysis_stats_has_unknown_reputation(mock_get):
    mock_get.return_value.status_code = 200
    mock_get.return_value.json.return_value = {"data": {"attributes": {}}}

    report = check_domain("example.org", api_key="fake-test-key")

    assert report["status"] == "unknown"
    assert "malicious" not in report


def test_collects_unique_domains_with_header_and_link_roles():
    candidates = collect_domain_candidates({
        "from": "Support <team@PUBLIC.example.com>",
        "reply_to": "help@public.example.com",
        "return_path": "<bounce@mailer.example.net>",
        "iocs": {
            "domains": ["public.example.com", "destination.example.net"],
            "link_mismatches": [{
                "displayed_domain": "public.example.com",
                "actual_domain": "destination.example.net",
            }],
        },
    })

    assert candidates == {
        "public.example.com": ["Displayed link", "Link IOC", "Reply-To", "Sender"],
        "mailer.example.net": ["Return-Path"],
        "destination.example.net": ["Link IOC", "Link destination"],
    }


@patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "fake-test-key"})
@patch("core.threat_intel.requests.get")
def test_batch_skips_reserved_domain_and_stops_on_rate_limit(mock_get):
    mock_get.return_value.status_code = 429

    reports = check_domain_batch({
        "sender.example": ["Sender"],
        "example.org": ["Link destination"],
        "example.net": ["Reply-To"],
    })

    assert [report["status"] for report in reports] == ["invalid", "rate_limited"]
    assert reports[0]["sources"] == ["Sender"]
    mock_get.assert_called_once()
    assert mock_get.call_args.args[0].endswith("/domains/example.org")
