
def get_severity(score):
    """
    Classify vulnerability using CVSS base score.
    """

    if score is None:
        return "UNKNOWN"

    if score >= 9.0:
        return "CRITICAL"

    elif score >= 7.0:
        return "HIGH"

    elif score >= 4.0:
        return "MEDIUM"

    elif score > 0:
        return "LOW"

    return "NONE"

