from pathlib import Path

from seed_fixture import seed_copy


def suites(c):
    # Stage 0 checks modules directly and forwards catalogue and search.
    seed = seed_copy(c.tmp / "sdk_catalog", Path(c.qqc), forward_to=Path(c.qq))
    return [("test_sdk_catalog_path", (*c.sh, "--qqc", str(seed)))]
