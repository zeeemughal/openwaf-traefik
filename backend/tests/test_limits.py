# SPDX-License-Identifier: Apache-2.0
"""Review finding A4: nothing may be dropped silently because a rule-id block is full - too many entries is a
validation error. The id blocks must not overlap."""

import itertools

import pytest

from openwaf import config, exempt, ruleids
from openwaf.config import ConfigError


def many(key, n, item):
    return {key: [item(i) for i in range(n)]}


CASES = [
    ("access_rules", lambda i: {"name": f"r{i}", "ips": [f"192.0.2.{i % 250}"]}),
    ("url_allow", lambda i: {"path": f"/p{i}"}),
    ("exclusions", lambda i: {"rules": [str(100000 + i)]}),
]


@pytest.mark.parametrize("key,item", CASES)
def test_one_over_the_limit_is_an_error(key, item):
    limit = ruleids.LIMITS[key]
    config.parse(many(key, limit, item))  # at the limit: fine
    with pytest.raises(ConfigError, match=f"{key}: at most {limit}"):
        config.parse(many(key, limit + 1, item))


def test_sites_limit():
    limit = ruleids.LIMITS["sites"]
    with pytest.raises(ConfigError, match=f"sites: at most {limit}"):
        config.parse({"sites": {f"s{i}.example.com": {} for i in range(limit + 1)}})


def test_country_limits():
    with pytest.raises(ConfigError, match="network_exempt_paths: at most"):
        config.parse({"network_exempt_paths": [f"/p{i}" for i in range(exempt.MAX + 1)]})
    # an older file's countries.exempt_paths is moved, never refused: cut to the limit
    old = config.parse({"countries": {"exempt_paths": [f"/p{i}" for i in range(exempt.MAX + 5)]}})
    assert len(old.network_exempt_paths) == exempt.MAX
    with pytest.raises(ConfigError, match=r"countries\.sites: at most"):
        config.parse(
            {
                "countries": {
                    "sites": {
                        f"s{i}.example.com": {"setting": "off"} for i in range(ruleids.LIMITS["country_sites"] + 1)
                    }
                }
            }
        )


def test_id_blocks_do_not_overlap_and_stay_in_the_reserved_range():
    spans = sorted((b.first, b.last, name) for name, b in ruleids.BLOCKS.items())
    for (_f1, l1, n1), (f2, _l2, n2) in itertools.pairwise(spans):
        assert l1 < f2, f"{n1} overlaps {n2}"
    assert spans[0][0] >= 4100000 and spans[-1][1] <= 4199999


# review PR #10, finding 14: the fixed ids (and the ids every rate limit uses after its block id) were not checked
IDS_PER_ENTRY = {"rate_limits": ruleids.RATE_IDS_PER_RULE, "limit_paths": 2}


def fixed_ids() -> dict[int, str]:
    """Every fixed id in ruleids (ints, tuples and dicts of ints named in upper case), id -> name."""
    out: dict[int, str] = {}
    for name, value in vars(ruleids).items():
        if not name.isupper() or name in ("BLOCKS", "LIMITS", "RATE_IDS_PER_RULE", "RATE_RULES_PER_COLLECTION"):
            continue
        values = value.values() if isinstance(value, dict) else value if isinstance(value, tuple) else [value]
        for rule_id in values:
            assert isinstance(rule_id, int), name
            assert rule_id not in out, f"{name} reuses {rule_id} ({out.get(rule_id)})"
            out[rule_id] = name
    return out


def test_every_id_is_unique_and_reserved():
    owner = fixed_ids()
    assert len(owner) > 20
    for name, block in ruleids.BLOCKS.items():
        per_entry = IDS_PER_ENTRY.get(name, 1)
        assert per_entry <= block.step, name
        for n in range(1, block.size + 1):
            for offset in range(per_entry):
                rule_id = block.id(n) + offset
                assert rule_id not in owner, f"{name}[{n}]+{offset} = {rule_id} is also {owner[rule_id]}"
                owner[rule_id] = name
    assert all(4100000 <= rule_id <= 4199999 for rule_id in owner)
