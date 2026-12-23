from src.auditor import audit_dockerfile


def test_catches_insecure_dockerfile():
    bad = "FROM python:latest\nENV API_KEY=hardcoded\nUSER root\n"
    res = audit_dockerfile(bad)
    rules = {f["rule"] for f in res["findings"]}
    assert not res["passed"]
    assert {"DA001", "DA003", "DA005", "DA007"} <= rules


def test_hardened_dockerfile_passes():
    good = "FROM python:3.12-slim\nUSER appuser\nHEALTHCHECK CMD true\n"
    res = audit_dockerfile(good)
    assert res["passed"]
    assert res["findings"] == []
