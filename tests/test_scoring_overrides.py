import pytest

from wardlint.core.scoring import DEFAULT_DEDUCTIONS, calculate_score


def test_scoring_partial_override():
    findings = [{'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}]
    score_default, _ = calculate_score(findings)
    assert score_default == 85

    # Override CSP deduction to 20 -> score 80
    score_override, _ = calculate_score(findings, deductions={'Missing Content-Security-Policy': 20})
    assert score_override == 80

    # Subsequent call without deductions still gives default score 85 (defaults not mutated)
    score_after, _ = calculate_score(findings)
    assert score_after == 85
    assert DEFAULT_DEDUCTIONS['Missing Content-Security-Policy'] == 15


def test_scoring_unknown_key_raises_value_error():
    findings = []
    with pytest.raises(ValueError):
        calculate_score(findings, deductions={'UnknownKey': 10})
