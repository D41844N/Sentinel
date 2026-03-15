"""
Sentinel MCP Server.

Provides tools for PII detection and compliance policy lookup.
"""

import sys
from fastmcp import FastMCP
from policy_engine import get_handling_rule
from presidio_analyzer import AnalyzerEngine

print("Initializing Sentinel with NLP...", file=sys.stderr)
analyzer = AnalyzerEngine(default_score_threshold=0.4)

mcp = FastMCP("Sentinel_Compliance_Auditor")


@mcp.tool()
def check_compliance_policy(entity_type: str) -> str:
    """Query the compliance knowledge graph for handling rules."""
    rule = get_handling_rule(entity_type.upper())
    return f"Graph Enforcement: Entity {entity_type} MUST BE {rule}"


@mcp.tool()
def scan_text_for_pii(text: str) -> list[dict]:
    """Scan text for PII entities (credit cards, emails, phone numbers)."""
    target_entities = ["CREDIT_CARD", "EMAIL_ADDRESS", "PHONE_NUMBER"]
    results = analyzer.analyze(text=text, entities=target_entities, language="en")

    return [
        {
            "entity_type": r.entity_type,
            "score": r.score,
            "detected_text": text[r.start : r.end],
        }
        for r in results
    ]


if __name__ == "__main__":
    mcp.run()
