#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Engine watcher: hand-written rule files are tested and reloaded live; broken ones keep the old rules running.
# shellcheck source-path=SCRIPTDIR
. ./lib.sh
H=app.localhost

echo "== live rule reload (watcher, official image unchanged)"
check "watcher started" wait_status started
# appended: the initial file masks the plugin's engine key in the audit log (keep that line in hand-written rules)
printf '%s\n' 'SecRule REQUEST_HEADERS:X-Test "@streq block" "id:4199001,phase:1,deny,status:403,log,msg:'"'"'OpenWAF e2e rule'"'"'"' >> run/rules/openwaf-before.conf
check "valid rule -> reloaded" wait_status reloaded
expect "new rule active without restart" 403 $H -H "X-Test: block" "$U/"
echo 'SecRule REQUEST_HEADERS:X-Test "@streq x" "id:4199002,phase:1,deny,nonsense_action"' >> run/rules/openwaf-before.conf
check "broken rule -> reported invalid" wait_status invalid
expect "sites keep working on old rules" 200 $H "$U/"
expect "old rule still active"           403 $H -H "X-Test: block" "$U/"
sed -i.bak '/nonsense_action/d' run/rules/openwaf-before.conf && rm -f run/rules/openwaf-before.conf.bak
check "fixed rule -> reloaded" wait_status reloaded
