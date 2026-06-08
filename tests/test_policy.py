from reverse_agent.core.policy import Decision, PolicyEngine


def test_static_operations_are_allowed():
    engine = PolicyEngine()
    decision = engine.decide("static_pe_parse")
    assert decision.decision == Decision.ALLOW
    assert "static" in decision.reason.lower()


def test_dangerous_operations_are_denied():
    engine = PolicyEngine()
    decision = engine.decide("execute_sample")
    assert decision.decision == Decision.DENY
    assert "forbid" in decision.reason.lower() or "denied" in decision.reason.lower()


def test_unknown_operations_are_denied_by_default():
    engine = PolicyEngine()
    decision = engine.decide("unknown_future_capability")
    assert decision.decision == Decision.DENY
    assert decision.operation == "unknown_future_capability"
