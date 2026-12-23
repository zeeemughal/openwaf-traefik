# SPDX-License-Identifier: Apache-2.0
"""Custom rules must never smuggle Apache directives past the validator (review finding A1).

Apache continues a line only on a single backslash immediately before the newline; a validator that also treats
`\\` + trailing spaces or `\\\\` as a continuation can be tricked into reading the next physical line as part of a
comment, while Apache executes it (e.g. a piped SecAuditLog = command execution on reload).
"""

import pytest

from openwaf.config import check_custom_rules, logical_lines

SMUGGLE = [
    '# harmless comment \\   \nSecAuditLog "|/bin/touch /tmp/pwned"\n',  # backslash + trailing spaces
    '# harmless comment \\\t\nErrorLog "|/bin/sh -c id"\n',  # backslash + tab
    "# harmless comment \\\\\nInclude /etc/passwd\n",  # escaped backslash
    'SecRule ARGS "@rx x" "id:10001,phase:1,pass" \\  \nLoadModule evil_module /tmp/x.so\n',
    "include /etc/passwd\n",  # Apache directives are case-insensitive
    '<IfModule security2_module>\nSecRule ARGS "@rx x" "id:10001,phase:1,pass"\n</IfModule>\n',
    # a directive on a continuation line
    'SecRule ARGS "@rx x" "id:10001,phase:1,pass,msg:\'x\'" \\\n    ErrorLog "|/bin/sh"\n',
    'SecRule ARGS "@rx x" "id:10001,phase:1,pass,logdata:\'|/bin/sh\'"\n',  # piped target anywhere
    'SecAction "id:10001,phase:1,pass,EXEC:/bin/sh"\n',
]


@pytest.mark.parametrize("text", SMUGGLE)
def test_smuggled_directives_rejected(text):
    with pytest.raises(ValueError):
        check_custom_rules(text)


def test_apache_continuation_semantics():
    # only a single backslash right before the newline continues the line (httpd cfg_getline)
    assert [x[1] for x in logical_lines("a \\\nb\n")] == ["a  b"]
    assert [x[1] for x in logical_lines("a \\  \nb\n")] == ["a \\  ", "b"]
    assert [x[1] for x in logical_lines("a \\\\\nb\n")] == ["a \\\\", "b"]


@pytest.mark.parametrize(
    "text",
    [
        'SecRule ARGS "@rx x" "id:10001,phase:2,deny"\n',
        'SecRule ARGS|ARGS_NAMES "@rx x" "id:10001,phase:2,t:none,deny"\n',
        "# a comment\n\nSecMarker MY_END\n",
    ],
)
def test_normal_rules_still_allowed(text):
    assert check_custom_rules(text) == text


# review of #22 (round 2, M2): Apache joins continuation lines without a space (`41080\` + `07` = 4108007); custom
# rules are checked line by line exactly as written to the rules file, so continuation lines are refused outright
@pytest.mark.parametrize(
    "text",
    [
        'SecRule ARGS "@rx x" \\\n    "id:10001,phase:2,deny"\n',
        'SecRule ARGS|ARGS_NAMES "@rx x" "id:10001,\\\n    phase:2,\\\n    t:none,\\\n    deny"\n',
        "# a comment \\\nSecRuleRemoveById 4108007\n",
        "SecRuleRemoveById 41080\\\n07\n",
        "SecMarker X \\  \n",
    ],
)
def test_continuation_lines_are_refused(text):
    with pytest.raises(ValueError, match="continuation line"):
        check_custom_rules(text)


def test_the_documented_filename_mismatch_exception_is_accepted():
    # docs/guides/body-limits.md: .NET uploads with a non-ASCII file name (ModSecurity 2.9.17's rule 200005 flag)
    line = 'SecRuleUpdateTargetById 200005 "!TX:MSC_MULTIPART_FILENAME_MISMATCH"'
    assert check_custom_rules(line) == line


def test_the_documented_scoped_filename_mismatch_exception_is_accepted():
    # docs/guides/body-limits.md: the same exception for one path and host (phase 1, chained, ctl)
    text = (
        'SecRule REQUEST_FILENAME "@beginsWith /api/upload" '
        '"id:1010,phase:1,t:none,t:urlDecodeUni,t:normalizePath,pass,nolog,chain"\n'
        'SecRule REQUEST_HEADERS:Host "@rx ^app\\.example\\.com\\.?(?::[0-9]+)?$" '
        '"t:none,t:lowercase,ctl:ruleRemoveTargetById=200005;TX:MSC_MULTIPART_FILENAME_MISMATCH"\n'
    )
    assert check_custom_rules(text) == text
