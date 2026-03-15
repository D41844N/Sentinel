import networkx as nx

def build_compliance_graph():
    # Initialize a Directed Graph
    G = nx.DiGraph()
    
    # 1. Add Regulatory Policies
    G.add_node("PCI-DSS", type="Policy")
    G.add_node("GDPR-Internal", type="Policy")
    
    # 2. Add Data Entities
    G.add_node("CREDIT_CARD", type="Entity")
    G.add_node("EMAIL_ADDRESS", type="Entity")
    G.add_node("PHONE_NUMBER", type="Entity")
    
    # 3. Add Execution Actions
    G.add_node("MASK_ALL_BUT_LAST_4", type="Action")
    G.add_node("REDACT_ENTIRELY", type="Action")
    
    # 4. Build the Enforced Relationships (The Graph Logic)
    # PCI-DSS -> governs -> Credit Cards -> must be -> Masked
    G.add_edge("PCI-DSS", "CREDIT_CARD", relation="GOVERNS")
    G.add_edge("CREDIT_CARD", "MASK_ALL_BUT_LAST_4", relation="MUST_BE")
    
    # GDPR -> governs -> Emails/Phones -> must be -> Redacted
    G.add_edge("GDPR-Internal", "EMAIL_ADDRESS", relation="GOVERNS")
    G.add_edge("EMAIL_ADDRESS", "REDACT_ENTIRELY", relation="MUST_BE")
    
    G.add_edge("GDPR-Internal", "PHONE_NUMBER", relation="GOVERNS")
    G.add_edge("PHONE_NUMBER", "REDACT_ENTIRELY", relation="MUST_BE")
    
    return G

def get_handling_rule(entity_type: str) -> str:
    """Queries the graph to find the required action for a given entity."""
    G = build_compliance_graph()
    
    # Check if the entity exists in our ruleset
    if entity_type in G:
        # Traverse the graph to find what this entity "MUST_BE"
        for neighbor in G.successors(entity_type):
            edge_data = G.get_edge_data(entity_type, neighbor)
            if edge_data.get('relation') == 'MUST_BE':
                return neighbor
                
    return "NO_SPECIFIC_RULE_FOUND"

if __name__ == "__main__":
    # Test the graph query
    test_entity = "CREDIT_CARD"
    rule = get_handling_rule(test_entity)
    print(f"Graph query successful! Rule for {test_entity} is: {rule}")