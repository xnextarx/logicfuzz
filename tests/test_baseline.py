from logicfuzz.baseline import load_baseline, partition_new, save_baseline, summary_lines
from logicfuzz.engine.runner import meets_gate
from logicfuzz.model import Finding


def _f(kind, endpoint, sev="high"):
    return Finding(kind=kind, title="x", severity=sev, endpoint=endpoint, invariant_id=kind.lower())


def test_partition_new_splits_by_fingerprint():
    a, b, c = _f("BOLA", "GET /a"), _f("BFLA", "GET /b"), _f("BOLA", "GET /c")
    known = {a.fingerprint, b.fingerprint}
    new, seen = partition_new([a, b, c], known)
    assert new == [c]
    assert seen == [a, b]


def test_save_and_load_roundtrip(tmp_path):
    findings = [_f("BOLA", "GET /a"), _f("BOLA", "GET /a"), _f("BFLA", "GET /b")]
    path = tmp_path / "sub" / "baseline.json"
    n = save_baseline(path, findings)
    assert n == 2  # dedup por fingerprint
    assert load_baseline(path) == {f.fingerprint for f in findings}


def test_baseline_suppresses_known_from_gate(tmp_path):
    findings = [_f("BOLA", "GET /a", "critical"), _f("BFLA", "GET /b", "low")]
    path = tmp_path / "baseline.json"
    save_baseline(path, findings)  # todo conocido

    new, _ = partition_new(findings, load_baseline(path))
    assert new == []
    assert meets_gate(new, "any") is False  # sin regresiones, no falla

    regression = [*findings, _f("MASS_ASSIGNMENT", "POST /c", "high")]
    new, _ = partition_new(regression, load_baseline(path))
    assert len(new) == 1
    assert meets_gate(new, "any") is True


def test_summary_lines_marks_new_only_with_baseline():
    a, b = _f("BOLA", "GET /a"), _f("BFLA", "GET /b")
    plain = summary_lines([a], None)
    assert "NUEVO" not in plain[0] and "conocido" not in plain[0]
    marked = summary_lines([a, b], {a.fingerprint})
    assert "conocido" in marked[0]
    assert "NUEVO" in marked[1]
