# SPDX-License-Identifier: Apache-2.0
"""Review finding A4: nothing may be dropped silently because a rule-id block is full - too many entries is a
validation error. The id blocks must not overlap."""

import itertools

import pytest

from openwaf import config, ruleids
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
    with pytest.raises(ConfigError, match="exempt_paths: at most"):
        config.parse(
            {"countries": {"exempt_paths": [f"/p{i}" for i in range(ruleids.LIMITS["country_exempt_paths"] + 1)]}}
        )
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
