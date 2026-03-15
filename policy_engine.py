"""
Compliance policy engine using NetworkX.

Builds an in-memory graph representing corporate security policies and their enforcement rules.
"""

import networkx as nx


def build_compliance_graph():
    """Construct the compliance policy graph with nodes and relationships."""
    G = nx.DiGraph()

    G.add_node("PCI-DSS", type="Policy")
    G.add_node("GDPR-Internal", type="Policy")

    G.add_node("CREDIT_CARD", type="Entity")
    G.add_node("EMAIL_ADDRESS", type="Entity")
    G.add_node("PHONE_NUMBER", type="Entity")

    G.add_node("MASK_ALL_BUT_LAST_4", type="Action")
    G.add_node("REDACT_ENTIRELY", type="Action")

    G.add_edge("PCI-DSS", "CREDIT_CARD", relation="GOVERNS")
    G.add_edge("CREDIT_CARD", "MASK_ALL_BUT_LAST_4", relation="MUST_BE")

    G.add_edge("GDPR-Internal", "EMAIL_ADDRESS", relation="GOVERNS")
    G.add_edge("EMAIL_ADDRESS", "REDACT_ENTIRELY", relation="MUST_BE")

    G.add_edge("GDPR-Internal", "PHONE_NUMBER", relation="GOVERNS")
    G.add_edge("PHONE_NUMBER", "REDACT_ENTIRELY", relation="MUST_BE")

    return G


def get_handling_rule(entity_type: str) -> str:
    """Look up what action should be applied to a given entity type."""
    G = build_compliance_graph()

    if entity_type in G:
        for neighbor in G.successors(entity_type):
            edge_data = G.get_edge_data(entity_type, neighbor)
            if edge_data.get("relation") == "MUST_BE":
                return neighbor

    return "NO_SPECIFIC_RULE_FOUND"


if __name__ == "__main__":
    test_entity = "CREDIT_CARD"
    rule = get_handling_rule(test_entity)
    print(f"Graph query successful! Rule for {test_entity} is: {rule}")
