# SPDX-License-Identifier: Apache-2.0
from openwaf.lint import lint


def test_clean():
    assert (
        lint(
            {
                "a.conf": 'SecRule ARGS "@rx x" "id:1,phase:1,deny,chain"\n'
                '    SecRule ARGS "@rx y" "t:none,setvar:tx.a=1"\n'
            }
        )
        == []
    )


def test_problems_are_found():
    p = lint(
        {
            "a.conf": "\n".join(
                [
                    'SecRule ARGS "@rx x "id:1,phase:1,deny"',  # unbalanced quotes
                    'SecRule ARGS "@rx x" "phase:1,deny"',  # no id
                    'SecRule ARGS "@rx x" "id:2,phase:1,pass,setvar:tx.a=1,chain"',  # side effect on chain starter
                    'SecAction "id:3,phase:1,pass"',  # chain not continued
                    'SecRule ARGS "@rx x" "id:2,phase:1,pass"',  # duplicate id
                    'SecRule ARGS "@rx x" "id:4,phase:1,pass,chain"',  # ends inside chain
                ]
            )
        }
    )
    text = "\n".join(p)
    for needle in (
        "unbalanced quotes",
        "rule without id",
        "side effect",
        "chain not continued",
        "duplicate id",
        "ends inside a chain",
    ):
        assert needle in text, needle


def test_non_conf_ignored():
    assert lint({"x.txt": '"'}) == []
