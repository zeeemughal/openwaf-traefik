# SPDX-License-Identifier: Apache-2.0
"""The plugin's chain decisions (plugin/testdata/label-chains.json, also run by plugin/openwaf_test.go) through
labels.analyse - what `openwaf sites` reports must match what the plugin does (review of #10, finding 17)."""

import json
from pathlib import Path

import pytest

from openwaf import enginekey, labels
from openwaf.config import Labels

FIXTURE = Path(__file__).resolve().parents[2] / "plugin" / "testdata" / "label-chains.json"
CASES = json.loads(FIXTURE.read_text())["cases"]
KEY = "fixture-engine-key-0123456789abcdefghij"


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_chain_case(case):
    middlewares = {}
    for i, options in enumerate(case["chain"]):
        options = dict(options)
        if not options.get("settingsOnly"):
            options.update(wafUrl="http://engine", engineKeyFile="/dynamic/openwaf/engine-key")
        middlewares[f"m{i}"] = options
    policy = Labels(stricter_only=False) if case["relax"] else Labels(stricter_only=True)
    result = labels.analyse(list(middlewares), middlewares, policy, enginekey.digest(KEY))
    assert result is not None
    expected = case["expected"]
    index = expected["inspectedBy"]
    assert result["inspected_by"] == (f"m{index}" if index >= 0 else "")
    sent = result["requested"] if index >= 0 else {}
    assert sent.get("mode", "") == expected["mode"]
    assert sent.get("paranoia", 0) == expected["paranoia"]
    assert sent.get("exclude_rules", []) == expected["exclude"]
    applied = result["applied"]
    assert applied.get("fail_open", False) == expected["failOpen"]
    assert applied.get("skip_static_files", False) == expected["static"]
