import sys
from fastmcp import FastMCP
from policy_engine import get_handling_rule
from presidio_analyzer import AnalyzerEngine

# Since it's in pyproject.toml, we can just load it normally.
# No more custom configurations or downloading inside the script!
print("Initializing Sentinel with High-Accuracy NLP...", file=sys.stderr)
analyzer = AnalyzerEngine(default_score_threshold=0.4)

mcp = FastMCP("Sentinel_Compliance_Auditor")

@mcp.tool()
def check_compliance_policy(entity_type: str) -> str:
    """Query the corporate compliance Knowledge Graph for handling rules."""
    rule = get_handling_rule(entity_type.upper())
    return f"Graph Enforcement: Entity {entity_type} MUST BE {rule}"

@mcp.tool()
def scan_text_for_pii(text: str) -> list[dict]:
    """Scan raw text for PII using the Large Accuracy Model."""
    target_entities = ["CREDIT_CARD", "EMAIL_ADDRESS", "PHONE_NUMBER"]
    
    # The 'lg' model is much better at catching spaced numbers and complex names
    results = analyzer.analyze(text=text, entities=target_entities, language="en")
    
    return [{
        "entity_type": r.entity_type,
        "score": r.score,
        "detected_text": text[r.start:r.end]
    } for r in results]

if __name__ == "__main__":
    mcp.run()