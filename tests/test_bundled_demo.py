"""The committed native demo must work on every supported CI platform."""

import json
from pathlib import Path

from blastradius.indexer import index_repository
from blastradius.queries import ImpactAnalyzer
from blastradius.store import read_graph

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "demos/checkout.rl"


def test_bundled_native_and_seed_match_current_fixture() -> None:
    native = read_graph(DATABASE).to_dict()
    seed = json.loads((ROOT / "demos/checkout.seed.json").read_text())
    assert native == seed
    fresh = index_repository(ROOT / "examples/checkout").to_dict()
    for key in ("nodes", "edges", "warnings"):
        assert native[key] == fresh[key], f"Rebuild bundled demo: stale {key}"


def test_bundled_native_demo_answers_documented_queries() -> None:
    analyzer = ImpactAnalyzer(DATABASE)
    impact = analyzer.impact(["api/pricing.py"], hops=3)
    assert {item["path"]: item["hops"] for item in impact["affected"]} == {
        "api/main.py": 1,
        "tests/test_checkout.py": 2,
        "web/checkout.ts": 2,
        "web/app.ts": 3,
    }
    assert impact["suggested_tests"] == ["tests/test_checkout.py"]
    assert not impact["truncated"]
    env = analyzer.impact(["CHECKOUT_ENABLED"])
    assert {item["path"] for item in env["affected"]} == {
        ".env.example",
        "compose.yaml",
        "api/main.py",
        "tests/test_checkout.py",
        "web/checkout.ts",
        "web/app.ts",
    }
