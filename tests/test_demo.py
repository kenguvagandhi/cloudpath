"""Golden tests: the bundled demo must show exactly its planted attack paths, and every fix must work."""

from pathlib import Path

from cloudpath.engine import scan
from cloudpath.remediate import fixes

EXPECTED = {
    "public-data-bucket",
    "ssrf-metadata-credential-theft",
    "k8s-to-aws-privilege-escalation",
    "container-escape",
    "k8s-secrets-theft",
}


def test_demo_finds_exactly_the_planted_paths(demo_copy: Path):
    result = scan(demo_copy, extra_scanners=False)
    assert sorted(p.pattern for p in result.paths) == sorted(EXPECTED)
    assert result.warnings == []


def test_safe_resources_in_demo_are_not_flagged(demo_copy: Path):
    result = scan(demo_copy, extra_scanners=False)
    on_paths = {n.id for p in result.paths for n in p.nodes}
    assert "aws_s3_bucket.logs" not in on_paths
    assert "k8s:Deployment/shop/web-frontend" not in on_paths
    assert not any(f.resource == "aws_s3_bucket.logs" for f in result.findings)


def test_path_ids_are_stable(demo_copy: Path):
    a = scan(demo_copy, extra_scanners=False)
    b = scan(demo_copy, extra_scanners=False)
    assert [p.id for p in a.paths] == [p.id for p in b.paths]


def test_every_demo_path_gets_a_validated_fix(demo_copy: Path):
    result = scan(demo_copy, extra_scanners=False)
    for p in result.paths:
        fix = fixes.propose(demo_copy, result, p)
        assert fix.validated, (p.pattern, fix.manual_steps)
        assert fix.diff.startswith("--- a/")


def test_applying_all_fixes_removes_every_path(demo_copy: Path):
    for _ in range(10):
        result = scan(demo_copy, extra_scanners=False)
        if not result.paths:
            break
        fix = fixes.propose(demo_copy, result, result.paths[0])
        assert fix.validated
        fixes.apply(demo_copy, fix)
    assert scan(demo_copy, extra_scanners=False).paths == []


def test_steps_are_plain_english(demo_copy: Path):
    result = scan(demo_copy, extra_scanners=False)
    for p in result.paths:
        assert len(p.steps) == len(p.edges)
        for s in p.steps:
            assert s[0].isupper() and s.endswith(".")
            assert "{" not in s
