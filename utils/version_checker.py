
import re


def parse_version(version):
    """
    Parse numeric version components.
    Returns None for versions that cannot be safely compared.
    """
    if not version or version in ("*", "-", "NA"):
        return None

    parts = re.findall(r"\d+", version)

    if not parts:
        return None

    # Avoid comparing versions with unusual suffixes.
    if re.search(r"[a-zA-Z]", version):
        return None

    return tuple(int(part) for part in parts)


def compare_versions(first, second):
    """
    Returns:
        -1 if first < second
         0 if first == second
         1 if first > second
        None if comparison is unsafe
    """
    a = parse_version(first)
    b = parse_version(second)

    if a is None or b is None:
        return None

    length = max(len(a), len(b))
    a = a + (0,) * (length - len(a))
    b = b + (0,) * (length - len(b))

    if a < b:
        return -1

    if a > b:
        return 1

    return 0


def check_version_range(
    version,
    start_including=None,
    start_excluding=None,
    end_including=None,
    end_excluding=None
):
    """
    Check whether a version falls inside NVD's version boundaries.

    Returns True, False, or None when it cannot be determined.
    """

    if not version:
        return None

    boundaries = [
        start_including,
        start_excluding,
        end_including,
        end_excluding
    ]

    for boundary in boundaries:
        if boundary and compare_versions(version, boundary) is None:
            return None

    if start_including:
        result = compare_versions(version, start_including)
        if result < 0:
            return False

    if start_excluding:
        result = compare_versions(version, start_excluding)
        if result <= 0:
            return False

    if end_including:
        result = compare_versions(version, end_including)
        if result > 0:
            return False

    if end_excluding:
        result = compare_versions(version, end_excluding)
        if result >= 0:
            return False

    return True
