from datetime import datetime, timezone


def recommend_response(prediction):
    """Generate human-in-the-loop defense guidance; never changes network rules."""
    level = prediction.get("risk_level", "LOW")
    anomaly = bool(prediction.get("anomaly", False))
    attack_type = prediction.get("attack_type", "Unknown")

    playbook = {
        "LOW": [
            "Continue normal monitoring.",
            "Keep logs available for correlation.",
            "No containment action is required from this prototype.",
        ],
        "MEDIUM": [
            "Increase monitoring for the related source and destination.",
            "Collect packet/flow evidence and correlate with authentication or application logs.",
            "Ask an administrator to validate whether the activity is expected.",
        ],
        "HIGH": [
            "Create a high-priority incident for analyst review.",
            "Inspect the affected service, source, destination, ports and recent events.",
            "Consider temporary rate limiting only after validation and according to policy.",
        ],
        "CRITICAL": [
            "Escalate immediately to the security administrator or incident-response team.",
            "Validate the suspected source and impacted asset using independent evidence.",
            "If confirmed and authorized, apply containment such as isolation or rate limiting.",
        ],
    }
    steps = list(playbook.get(level, playbook["LOW"]))
    if anomaly and level in {"LOW", "MEDIUM"}:
        steps.insert(1, "Review the Isolation Forest anomaly because the behavior differs from learned normal traffic.")

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_level": level,
        "attack_type": attack_type,
        "recommended_action": steps[0],
        "steps": steps,
        "automatic_blocking_enabled": False,
        "requires_human_validation": True,
    }

