
import os
import ipaddress
import re

import requests

from core.detection_rules import get_email_domain


VT_API_URL = "https://www.virustotal.com/api/v3"
MAX_DOMAINS_PER_LOOKUP = 4
RESERVED_DOMAIN_SUFFIXES = (".example", ".invalid", ".test", ".localhost")
DOMAIN_MENTION = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z0-9-]+\b", re.IGNORECASE)


def mentions_reserved_domain(text):
    return any(
        domain.lower().endswith(RESERVED_DOMAIN_SUFFIXES)
        for domain in DOMAIN_MENTION.findall(text)
    )


def collect_domain_candidates(email_data):
    """Return unique domain names with their roles in the email."""
    candidates = {}

    def add(domain, source):
        if not domain:
            return
        domain = domain.strip().lower().rstrip(".")
        if domain:
            candidates.setdefault(domain, set()).add(source)

    for field, source in (
        ("from", "Sender"),
        ("reply_to", "Reply-To"),
        ("return_path", "Return-Path"),
    ):
        add(get_email_domain(email_data.get(field)), source)

    iocs = email_data.get("iocs", {})
    for mismatch in iocs.get("link_mismatches", []):
        add(mismatch.get("displayed_domain"), "Displayed link")
        add(mismatch.get("actual_domain"), "Link destination")
    for domain in iocs.get("link_destination_domains", []):
        add(domain, "Link destination")
    for domain in iocs.get("domains", []):
        add(domain, "Link IOC")

    return {domain: sorted(sources) for domain, sources in candidates.items()}


def check_domain_batch(candidates):
    """Check the selected domain names and stop on service-wide errors."""
    if len(candidates) > MAX_DOMAINS_PER_LOOKUP:
        raise ValueError(f"Select at most {MAX_DOMAINS_PER_LOOKUP} domains.")

    reports = []
    for domain, sources in candidates.items():
        report = check_domain(domain)
        reports.append({**report, "sources": sources})
        if report["status"] in {"auth_error", "not_configured", "rate_limited"}:
            break

    return reports


def validate_domain(domain):
    """
    Validate a domain before querying VirusTotal.
    Reject reserved sample domains.
    """
    if not isinstance(domain, str):
        return False

    domain = domain.strip().lower().rstrip(".")

    if not domain or len(domain) > 253:
        return False

    if domain.endswith(RESERVED_DOMAIN_SUFFIXES):
        return False

    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass

    labels = domain.split(".")

    if len(labels) < 2:
        return False

    for label in labels:
        if not label or len(label) > 63:
            return False

        if label.startswith("-") or label.endswith("-"):
            return False

        if not all(
            char.isascii()
            and (char.isalnum() or char == "-")
            for char in label
        ):
            return False

    return True


def check_domain(domain, api_key=None):
    """
    Retrieve an existing VirusTotal domain report.

    No file upload, URL submission or rescan.
    """
    domain = str(domain).strip().lower()

    # Normalize a trailing dot, if present.
    domain = domain.rstrip(".")

    if not validate_domain(domain):
        return {
            "domain": domain,
            "status": "invalid",
            "message": "Invalid or reserved sample domain."
        }

    key = api_key or os.getenv("VIRUSTOTAL_API_KEY")

    if not key:
        return {
            "domain": domain,
            "status": "not_configured",
            "message": "VirusTotal API key is missing."
        }

    headers = {
        "x-apikey": key,
        "accept": "application/json"
    }

    try:
        response = requests.get(
            f"{VT_API_URL}/domains/{domain}",
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {
                "domain": domain,
                "status": "unknown",
                "message": "No existing domain report."
            }

        if response.status_code == 429:
            return {
                "domain": domain,
                "status": "rate_limited",
                "message": "VirusTotal API quota exceeded."
            }

        if response.status_code in (401, 403):
            return {
                "domain": domain,
                "status": "auth_error",
                "message": "API key or permissions rejected."
            }

        response.raise_for_status()

        data = response.json()
        attributes = data["data"]["attributes"]

        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict) or not stats:
            return {
                "domain": domain,
                "status": "unknown",
                "message": "No VirusTotal analysis statistics are available.",
            }

        return {
            "domain": domain,
            "status": "found",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "last_analysis_date": attributes.get(
                "last_analysis_date"
            )
        }

    except (requests.RequestException, ValueError,
            KeyError, TypeError) as exc:
        return {
            "domain": domain,
            "status": "error",
            "message": type(exc).__name__
        }
