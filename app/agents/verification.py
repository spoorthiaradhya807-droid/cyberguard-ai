import re

from langchain_core.messages import HumanMessage, SystemMessage

from app.agents.schemas import ReportDraft
from app.agents.state import InvestigationState, normalize_text, trace_entry

REPORT_SYSTEM = """You write the prose sections of a security investigation report.
You are given ONLY verified findings, each with an ID like F2.

Rules:
- Use only facts stated in the verified findings. Do not add new facts, indicators or causes.
- After every factual statement, cite the finding ID in square brackets, e.g. [F2].
- Recommended actions are RECOMMENDATIONS for a human analyst. Nothing is executed automatically.
- Time order is not cause. Do not say that one process or system caused or 'initiated' something
  unless a verified finding says so; use 'afterwards' for order only.
- A finding whose claim ends with 'Agent assessment (model-made): unclear' is not shown to relate to the
  incident. Do not describe such CVEs in the analysis; the report table already lists them.
- The line "Final severity" is the severity of this report. A finding may mention an earlier, lower triage
  severity; do not repeat that one as the report's severity.
- A flow-score "threshold" is a per-flow cut-off for the model's score. Never compare it with a count,
  a percentage or a share of flows.
- Use measured wording such as "indicates" or "is consistent with". Do not write that a system
  "is compromised" or that something is "confirmed" unless a verified finding says exactly that.
- In "limitations", state honestly what was not checked or cannot be concluded."""


MIN_QUOTE_CHARS = 6  # shorter quotes (e.g. 'Word') match almost anything, so they prove nothing


# ---------- deterministic checks (no LLM involved) ----------

def check_findings(findings: list[dict], evidence: list[dict]) -> dict:
    """A finding is supported only if its evidence exists and any quoted value appears in it."""
    evidence_by_id = {e["id"]: e for e in evidence}
    supported: list[str] = []
    unsupported: list[dict] = []

    for finding in findings:
        reason = None
        cited = finding.get("evidence_ids") or []
        if not cited:
            reason = "cites no evidence"
        else:
            missing = [e for e in cited if e not in evidence_by_id]
            if missing:
                reason = f"cites evidence that does not exist: {', '.join(missing)}"
        if reason is None and finding.get("quote"):
            quote = normalize_text(finding["quote"])
            if len(quote) < MIN_QUOTE_CHARS:
                reason = "quoted value is too short to count as proof"
        if reason is None and finding.get("quote"):
            found = any(
                quote in normalize_text(evidence_by_id[e]["content"]) for e in cited
            )
            if not found:
                reason = "quoted value does not appear in the cited evidence"
        if reason is None:
            supported.append(finding["id"])
        else:
            unsupported.append({"id": finding["id"], "reason": reason})

    total = len(findings)
    return {
        "checked": total,
        "supported": supported,
        "unsupported": unsupported,
        "supported_ratio": (len(supported) / total) if total else 0.0,
    }


def check_report_citations(text: str, valid_ids: set[str]) -> list[str]:
    """Return citation problems: finding IDs cited in prose that are not verified findings."""
    cited: set[str] = set()
    # Matches [F2] and also grouped citations such as [F1, F4, F5].
    for group in re.findall(r"\[(F\d+(?:\s*,\s*F\d+)*)\]", text):
        cited.update(part.strip() for part in group.split(","))
    return [f"report cites {fid}, which is not a verified finding" for fid in sorted(cited - valid_ids)]


def overall_confidence(findings: list[dict], check: dict) -> float:
    """Heuristic (NOT calibrated): mean confidence of supported findings x supported ratio."""
    by_id = {f["id"]: f for f in findings}
    values = [by_id[i]["confidence"] for i in check["supported"] if i in by_id]
    if not values:
        return 0.0
    return round((sum(values) / len(values)) * check["supported_ratio"], 3)


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _threat_intel_section(state: InvestigationState, check: dict) -> list[str]:
    entries = state.get("threat_intel") or []
    skipped = state.get("ti_skipped") or []
    if state.get("ti_status") == "declined":
        lines = ["", "## Threat intelligence (ThreatFox)",
                 "_Not performed: the analyst declined to send indicators to ThreatFox._"]
    elif entries:
        lines = ["", "## Threat intelligence (ThreatFox - analyst to review)",
                 "| Indicator | Type | ThreatFox result | Reporter confidence | Agent assessment |", "|---|---|---|---|---|"]
        for e in entries:
            if e["status"] in ("matched", "no_match") and e.get("finding_id") not in check["supported"]:
                continue
            if e["status"] == "matched":
                top = e["matches"][0]
                level = top["confidence_level"]
                result = f"{top['threat_type']}: {top['malware']} ({len(e['matches'])} match(es))"
                confidence = f"{level}%" if level is not None else "unknown"
                judge = f"{e['relation']}: {e['rationale']}" if e.get("rationale") else e.get("relation", "")
            elif e["status"] == "no_match":
                result, confidence, judge = "no match", "-", "-"
            else:
                result, confidence, judge = ("lookup failed" if e["status"] == "error" else "not looked up"), "-", "-"
            lines.append(f"| {_cell(e['value'])} | {e['type']} | {_cell(result)} | {confidence} | {_cell(judge)} |")
        note = "A match means abuse.ch contributors reported the indicator."
        if any(e["type"] in ("ip", "domain") for e in entries):
            note += " Shared hosting can put innocent addresses and domains on such lists."
        note += " No match does not mean safe: only IOCs from about the last 6 months are returned."
        lines += ["", f"_{note}_"]
    else:
        lines = []
    if lines and skipped:
        lines += ["", "Not looked up: " + "; ".join(f"{_cell(s['value'])} ({_cell(s['reason'])})" for s in skipped[:10])]
    return lines


def build_report_markdown(state: InvestigationState, report: dict, check: dict, confidence: float) -> str:
    findings = {f["id"]: f for f in state.get("findings", [])}
    lines = [
        f"# Investigation report: {state.get('title', 'Untitled')}",
        "",
        "**Status:** DRAFT - awaiting analyst approval",
        f"**Alert type:** {state.get('alert_type', 'unknown')}  ",
        f"**Preliminary severity:** {state.get('severity', 'unknown')}  ",
        f"**Confidence (heuristic):** {confidence}",
        "",
        "## Executive summary",
        report["executive_summary"],
        "",
        "## Analysis",
        report["analysis"],
        "",
        "## Verified findings",
        "| ID | Agent | Claim | Evidence | Confidence |",
        "|---|---|---|---|---|",
    ]
    for fid in check["supported"]:
        f = findings[fid]
        lines.append(
            f"| {f['id']} | {f['agent']} | {_cell(f['claim'])} | "
            f"{', '.join(f['evidence_ids'])} | {f['confidence']:.2f} |"
        )
    if not check["supported"]:
        lines.append("| - | - | No finding could be verified | - | - |")

    mappings = [m for m in state.get("attack_mappings", []) if m.get("mapping_finding_id") in check["supported"]]
    if mappings:
        lines += [
            "", "## MITRE ATT&CK mapping (suggested - analyst to review)",
            "| Technique | Tactic | Source finding | Why |", "|---|---|---|---|",
        ]
        for m in mappings:
            lines.append(
                f"| {m['technique_id']} {_cell(m['name'])} | {_cell(', '.join(m['tactics']))} | "
                f"{m['finding_id']} | {_cell(m['rationale'])} |"
            )

    vulns = [v for v in state.get("vulnerabilities", []) if v.get("finding_id") in check["supported"]]
    if vulns:
        lines += [
            "", "## Vulnerabilities (NVD data - analyst to review)",
            "| CVE | CVSS | CISA KEV | Related software | Agent assessment |", "|---|---|---|---|---|",
        ]
        for v in vulns:
            score = f"v{v['cvss_version']} {v['cvss_score']} {v['cvss_severity'] or ''}".strip() if v["cvss_score"] is not None else "not scored"
            where = ", ".join(v["software"]) + (" + named in alert" if v["mentioned_in_alert"] and v["software"] else "") \
                if v["software"] else "named in alert"
            lines.append(
                f"| {v['cve_id']} | {_cell(score)} | {'listed' if v['kev'] else 'not listed'} | {_cell(where)} | "
                f"{_cell(v['relevance'] + ': ' + v['rationale'])} |"
            )
        lines += ["", "_CISA KEV means CISA lists the vulnerability as exploited somewhere in the wild. "
                      "It does not show that this system was exploited or is vulnerable._"]

    lines += _threat_intel_section(state, check)

    lines += ["", "## Unsupported claims (excluded from conclusions)"]
    if check["unsupported"]:
        for item in check["unsupported"]:
            claim = _cell(findings[item["id"]]["claim"])
            lines.append(f"- {item['id']}: {claim} - **{item['reason']}**")
    else:
        lines.append("- None")

    lines += ["", "## Recommended actions (NOT executed - for analyst decision)"]
    actions = report.get("recommended_actions") or []
    lines += [f"- {_cell(a)}" for a in actions] or ["- None"]

    lines += ["", "## Evidence", "| ID | Source | Kind | Excerpt |", "|---|---|---|---|"]
    for e in state.get("evidence", []):
        excerpt = _cell(e["content"])[:200]
        lines.append(f"| {e['id']} | {e['source']} | {e['kind']} | {excerpt} |")

    lines += [
        "",
        "## Verification summary",
        f"- Findings checked: {check['checked']}",
        f"- Supported: {len(check['supported'])}",
        f"- Unsupported: {len(check['unsupported'])}",
        f"- Supported ratio: {check['supported_ratio']:.2f}",
        "- Note: 'supported' means the cited evidence exists and contains any quoted value. "
        "It does not prove the claim is true, and the confidence figure is a heuristic, not a probability.",
    ]
    for issue in check.get("report_issues", []):
        lines.append(f"- Report issue: {issue}")

    lines += ["", "## Limitations", report["limitations"], ""]
    return "\n".join(lines)


# ---------- the agent node ----------

def make_verification_node(llm):
    structured = llm.with_structured_output(ReportDraft)

    def verification_reporting(state: InvestigationState) -> dict:
        findings = state.get("findings", [])
        check = check_findings(findings, state.get("evidence", []))
        confidence = overall_confidence(findings, check)
        by_id = {f["id"]: f for f in findings}

        if check["supported"]:
            verified_text = "\n".join(
                f"[{fid}] {by_id[fid]['claim']} (evidence: {', '.join(by_id[fid]['evidence_ids'])})"
                for fid in check["supported"]
            )
            draft: ReportDraft = structured.invoke(
                [
                    SystemMessage(REPORT_SYSTEM),
                    HumanMessage(
                        f"Alert type: {state.get('alert_type')}\n"
                        f"Final severity: {state.get('severity')}\n\n"
                        f"Verified findings:\n{verified_text}"
                    ),
                ]
            )
            report = draft.model_dump()
            prose = " ".join([report["executive_summary"], report["analysis"]])
            check["report_issues"] = check_report_citations(prose, set(check["supported"]))
        else:
            report = {
                "executive_summary": "No finding could be verified against the evidence.",
                "analysis": "The agents' claims were not supported by the available evidence, "
                "so no conclusions are drawn.",
                "recommended_actions": ["Review the raw alert manually."],
                "limitations": "Report generated without model analysis because nothing was verified.",
            }
            check["report_issues"] = []

        check["overall_confidence"] = confidence
        markdown = build_report_markdown(state, report, check, confidence)
        return {
            "verification": check,
            "report": report,
            "report_markdown": markdown,
            "completed_agents": ["verification_reporting"],
            "trace": [
                trace_entry(
                    "verification_reporting",
                    f"Verified {len(check['supported'])}/{check['checked']} findings; "
                    f"{len(check['unsupported'])} unsupported; confidence {confidence}.",
                )
            ],
        }

    return verification_reporting
