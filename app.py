import json
import streamlit as st
from core.ai_analyzer import AIAnalysisError, OLLAMA_MODEL, analyze_email
from core.email_parser import parse_email
from core.risk_scoring import assess_email_risk
from core.threat_intel import (
    MAX_DOMAINS_PER_LOOKUP,
    check_domain_batch,
    collect_domain_candidates,
)
from core.mitre_mapping import map_mitre_attack
import sqlite3
from pathlib import Path
from core.case_manager import ALLOWED_TRANSITIONS, create_case
from core.case_store import CaseStore
from core.case_pdf import build_case_pdf
st.set_page_config(
    page_title="AI Phishing SOC Assistant",
    page_icon="🛡️",
    layout="wide"
)

CASE_DB_PATH = Path(__file__).resolve().parent / "data" / "cases.sqlite3"


def display_list(items, empty_message):
    """Display a list of strings."""
    if not items:
        st.info(empty_message)
        return

    for index, item in enumerate(items, start=1):
        st.code(f"{index}. {item}", language=None)

def render_case_management():
    st.header("Case Management")

    try:
        store = CaseStore(CASE_DB_PATH)
        cases = {case.case_id: case for case in store.list_cases()}
    except sqlite3.Error:
        st.error("Could not load saved cases.")
        return

    if not cases:
        st.info("Save an email investigation to create the first case.")
        return

    selected_id = st.selectbox(
        "Select a case",
        options=list(cases),
        format_func=lambda case_id: (
            f"{cases[case_id].subject or '(No subject)'} [{case_id[:8]}]"
        ),
        key="selected_case_id",
    )
    case = cases[selected_id]

    st.text(f"Case ID: {case.case_id}")
    st.text(f"Status: {case.status.value}")
    st.text(f"Created (UTC): {case.created_at:%Y-%m-%d %H:%M:%S}")
    st.download_button(
        label="Download Case PDF",
        data=build_case_pdf(case),
        file_name=f"case-{case.case_id}.pdf",
        mime="application/pdf",
    )

    for next_status in sorted(ALLOWED_TRANSITIONS[case.status]):
        if st.button(
            f"Move to {next_status.value}",
            key=f"case_status_{case.case_id}_{next_status.name}",
        ):
            try:
                store.update_status(case.case_id, next_status)
            except (sqlite3.Error, ValueError, KeyError):
                st.error("Could not update the case. Refresh and try again.")
            else:
                st.rerun()


def main():
    st.title("🛡️ AI Phishing SOC Assistant")
    st.caption("Email Investigation & Case Management")

    st.warning(
        "For investigation only. "
        "No URLs or attachments are executed. "
        "AI assessments require analyst review."
    )

    st.sidebar.title("SOC Investigation")

    st.sidebar.markdown(
        """
        **Available Features**
        - EML Parsing
        - Email Header Analysis
        - IOC Extraction
        - Attachment SHA-256
        - JSON Export
        """
    )

    page = st.sidebar.radio(
        "Go to", ("Investigation", "Case Management"), key="navigation"
    )
    if page == "Case Management":
        render_case_management()
        return

    uploaded_file = st.file_uploader(
        "Upload suspicious email (.eml)",
        type=["eml"],
        help="Maximum supported file size: 10 MB"
    )

    if uploaded_file is None:
        st.info(
            "Upload an .eml file to start investigation."
        )
        return

    try:
        raw = uploaded_file.getvalue()

        # Week 1: Email Forensics
        result = parse_email(raw)

        # Week 2: Detection & Risk Scoring
        assessment = assess_email_risk(result)

    except (ValueError, TypeError) as error:
        st.error(f"Cannot parse email: {error}")
        return

    except Exception:
        st.error(
            "An unexpected error occurred while "
            "parsing the email."
        )
        return

    st.success("Email parsed successfully!")

    
    # ==========================================
    # WEEK 2 - PHISHING RISK ASSESSMENT
    # ==========================================

    st.header("Phishing Risk Assessment")

    risk_score = assessment["risk_score"]
    risk_level = assessment["risk_level"]
    total_findings = assessment["total_findings"]

    risk_col1, risk_col2, risk_col3 = st.columns(3)

    risk_col1.metric(
        "Risk Score",
        f"{risk_score}/100"
    )

    risk_col2.metric(
        "Risk Level",
        risk_level
    )

    risk_col3.metric(
        "Detection Findings",
        total_findings
    )

    st.progress(
        min(1.0, max(0.0, risk_score / 100))
    )

    if risk_level == "High":
        st.error(
            "HIGH RISK: Multiple suspicious indicators detected."
        )

    elif risk_level == "Medium":
        st.warning(
            "MEDIUM RISK: Email requires analyst investigation."
        )

    else:
        st.info(
            "LOW RISK: Few indicators detected. "
            "This does not guarantee the email is safe."
        )

    st.subheader("Detection Findings")

    if assessment["findings"]:
        for finding in assessment["findings"]:
            with st.expander(
                f'{finding["rule_id"]} — '
                f'+{finding["score"]} points',
                expanded=True
            ):
                st.write(finding["description"])
    else:
        st.info(
            "No suspicious indicators matched the current rules."
        )

    st.divider()


    iocs = result["iocs"]

    st.subheader("Investigation Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "URLs",
        len(iocs["urls"])
    )

    col2.metric(
        "Domains",
        len(iocs["domains"])
    )

    col3.metric(
        "Attachments",
        len(result["attachments"])
    )

    col4.metric(
        "Link Mismatches",
        len(iocs["link_mismatches"])
    )

    st.caption(
        "Counts are investigation indicators, "
        "not a phishing risk score."
    )

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "Overview",
        "Email Headers",
        "IOC Analysis",
        "Email Content",
        "Attachments",
        "Threat Intelligence"
    ])

    # ---------- OVERVIEW ----------
    with tab1:
        st.subheader("Email Information")

        st.write("**Subject:**", result["subject"])
        st.write("**From:**", result["from"])
        st.write("**To:**", result["to"])
        st.write("**Date:**", result["date"])
        st.write("**Reply-To:**", result["reply_to"])

        st.divider()

        st.write("**Email SHA-256:**")
        st.code(
            result["email_sha256"],
            language=None
        )

        st.write(
            "**Email Size:**",
            f'{result["email_size"]} bytes'
        )

    # ---------- HEADERS ----------
    with tab2:
        st.subheader("Email Header Analysis")

        headers = {
            "From": result["from"],
            "From Address": result["from_address"],
            "To": result["to"],
            "Reply-To": result["reply_to"],
            "Return-Path": result["return_path"],
            "Date": result["date"],
            "Message-ID": result["message_id"]
        }

        st.json(headers)

        st.subheader("Authentication Results")

        if result["authentication_results"]:
            for item in result["authentication_results"]:
                st.code(item, language=None)
        else:
            st.info(
                "No Authentication-Results header found."
            )

        st.caption(
            "Authentication-Results values are "
            "unverified header claims in this MVP."
        )

    # ---------- IOC ANALYSIS ----------
    with tab3:
        st.subheader("Extracted URLs")

        display_list(
            iocs["urls"],
            "No URLs detected."
        )

        st.subheader("Extracted Domains")

        display_list(
            iocs["domains"],
            "No domains detected."
        )

        st.subheader("Extracted IP Addresses")

        display_list(
            iocs["ips"],
            "No IP addresses detected."
        )

        st.subheader("Hyperlink Mismatch Analysis")

        mismatches = iocs["link_mismatches"]

        if mismatches:
            st.warning(
                f"{len(mismatches)} hyperlink mismatch(es) "
                "detected."
            )

            for mismatch in mismatches:
                with st.expander("Suspicious hyperlink"):
                    st.write("**Displayed URL:**")
                    st.code(
                        mismatch["displayed_url"],
                        language=None
                    )

                    st.write("**Actual URL:**")
                    st.code(
                        mismatch["actual_url"],
                        language=None
                    )

                    st.write("**Displayed Domain:**")
                    st.code(
                        mismatch["displayed_domain"],
                        language=None
                    )

                    st.write("**Actual Domain:**")
                    st.code(
                        mismatch["actual_domain"],
                        language=None
                    )
        else:
            st.success(
                "No displayed URL/domain mismatches found."
            )

    # ---------- EMAIL CONTENT ----------
    with tab4:
        st.subheader("Plain Text Body")

        if result["body_text"]:
            st.text_area(
                "Email Text",
                value=result["body_text"],
                height=300,
                disabled=True
            )
        else:
            st.info("No plain text body found.")

        st.subheader("Raw HTML Source")

        if result["body_html"]:
            st.code(
                result["body_html"],
                language="html"
            )
        else:
            st.info("No HTML body found.")

        st.caption(
            "HTML is displayed as source code "
            "and is not rendered as a web page."
        )

    # ---------- ATTACHMENTS ----------
    with tab5:
        st.subheader("Attachment Analysis")

        attachments = result["attachments"]

        if not attachments:
            st.info("No attachments detected.")
        else:
            for attachment in attachments:
                st.write(
                    "**Filename:**",
                    attachment["filename"]
                )

                st.write(
                    "**Content Type:**",
                    attachment["content_type"]
                )

                st.write(
                    "**Size:**",
                    attachment["size"]
                )

                st.write("**SHA-256:**")
                st.code(
                    attachment["sha256"],
                    language=None
                )

                st.divider()

    
    # ---------- THREAT INTELLIGENCE ----------
    email_hash = result["email_sha256"]
    if st.session_state.get("vt_email_hash") != email_hash:
        st.session_state["vt_email_hash"] = email_hash
        st.session_state["vt_domain_reports"] = {}

    vt_reports = st.session_state.setdefault("vt_domain_reports", {})
    with tab6:
        st.subheader("VirusTotal Threat Intelligence")
        st.caption(
            "VirusTotal receives the selected domain names and can add them "
            "to its shared dataset. Select public indicators only."
        )
        candidates = collect_domain_candidates(result)
        if not candidates:
            st.info("No domains were extracted from this email.")
        else:
            selected_domains = st.multiselect(
                "Domains to check",
                options=sorted(
                    candidates, key=lambda domain: "Link destination" not in candidates[domain]
                ),
                format_func=lambda domain: f"{domain} ({', '.join(candidates[domain])})",
                max_selections=MAX_DOMAINS_PER_LOOKUP,
                key=f"vt_domains_{email_hash}",
            )
            if st.button(
                "Check Selected Domains",
                key="check_selected_domains",
                disabled=not selected_domains,
            ):
                with st.spinner("Checking VirusTotal reputation..."):
                    checked = check_domain_batch(
                        {domain: candidates[domain] for domain in selected_domains}
                    )
                for report in checked:
                    domain = report["domain"]
                    vt_reports.pop(domain, None)
                    vt_reports[domain] = report
                if checked[-1]["status"] in {"not_configured", "auth_error", "rate_limited"}:
                    st.error(checked[-1]["message"])
                if len(checked) < len(selected_domains):
                    st.info("The remaining domains were not checked.")

        if vt_reports:
            st.table(
                [
                    {
                        "Domain": report["domain"],
                        "Role": ", ".join(report["sources"]),
                        "Status": report["status"],
                        "Malicious": report.get("malicious"),
                        "Suspicious": report.get("suspicious"),
                        "Detail": report.get("message", ""),
                    }
                    for report in vt_reports.values()
                ]
            )

    domain_reports = list(vt_reports.values())
    # Preserve the single-report export field for consumers of older reports.
    vt_result = next(reversed(vt_reports.values()), None)

    for report in domain_reports:
        if report["status"] != "found" or "Link destination" not in report["sources"]:
            continue
        malicious = report.get("malicious") or 0
        suspicious = report.get("suspicious") or 0
        if malicious > 0 or suspicious > 0:
            st.warning(
                f"VirusTotal flagged link destination {report['domain']} "
                f"({malicious} malicious, {suspicious} suspicious). Analyst review required."
            )

    # ---------- AI SOC ANALYSIS ----------
    st.divider()
    st.subheader("AI SOC Analysis")
    st.caption(f"Local model: {OLLAMA_MODEL}")

    saved_ai = st.session_state.get("ai_analysis")
    if saved_ai and (
        saved_ai["email_hash"] != email_hash
        or saved_ai.get("domain_reputation") != domain_reports
    ):
        st.session_state.pop("ai_analysis", None)
        saved_ai = None

    if st.button("Analyze with AI", key="analyze_with_ai"):
        st.session_state.pop("ai_analysis", None)
        saved_ai = None

        try:
            with st.spinner("Analyzing with local Ollama..."):
                analysis = analyze_email(result, assessment, domain_reports or None)
        except AIAnalysisError as error:
            st.error(str(error))
        else:
            saved_ai = {
                "email_hash": email_hash,
                "domain_reputation": domain_reports,
                "output": analysis.model_dump(mode="json"),
            }
            st.session_state["ai_analysis"] = saved_ai

    if saved_ai:
        ai_output = saved_ai["output"]
        verdict_col, confidence_col = st.columns(2)
        verdict_col.metric("AI Verdict", ai_output["verdict"])
        confidence_col.metric("AI Confidence", ai_output["confidence"])
        st.warning("Analyst review required.")
        st.text(ai_output["summary"])

        with st.expander("AI Evidence and Recommendations"):
            st.markdown("**Evidence**")
            display_list(ai_output["evidence"], "No evidence cited.")
            st.markdown("**MITRE ATT&CK**")
            display_list(ai_output["mitre_attack"], "No technique suggested.")
            st.markdown("**Recommendations**")
            display_list(ai_output["recommendations"], "No recommendations.")
    # ---------- EXPORT ----------

    mitre_mapping = map_mitre_attack(assessment)
    st.subheader("MITRE ATT&CK Candidates")
    if not mitre_mapping:
        st.info("No technique candidate matched the detection rules.")

    for candidate in mitre_mapping:
        rules = ", ".join(candidate["evidence_rule_ids"])
        st.text(f"{candidate['technique_id']} - {candidate['name']} ({rules})")

    st.divider()

    st.subheader("Export Investigation")

    investigation_report = {
        "email_analysis": result,
        "risk_assessment": assessment,
        "threat_intelligence": vt_result,
        "domain_reputation": domain_reports,
        "mitre_mapping": mitre_mapping,
        "ai_analysis": (
            {"model": OLLAMA_MODEL, **saved_ai["output"]} if saved_ai else None
        ),
    }

    if st.button("Save Investigation as Case", key="save_investigation_as_case"):
        case = create_case(investigation_report)
        try:
            CaseStore(CASE_DB_PATH).add_case(case)
        except sqlite3.Error:
            st.error("Could not save the case.")
        else:
            st.success(f"Case saved: {case.case_id}")

    json_result = json.dumps(
        investigation_report,
        indent=4,
        ensure_ascii=False
    )

    st.download_button(
        label="Download Investigation JSON",
        data=json_result,
        file_name="investigation_report.json",
        mime="application/json"
    )


if __name__ == "__main__":
    main()
