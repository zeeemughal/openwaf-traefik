# Command line (CLI)

The `openwaf` command runs inside the backend container. Every change is applied at once: the backend writes
`openwaf.yml`, generates the rules, and the engine reloads them. If the engine refuses the new rules, the previous
rules **and** `openwaf.yml` are restored and the error is shown.

```sh
docker exec openwaf-backend openwaf status
```

Save typing with an alias (add it to `~/.bashrc`):

```sh
alias openwaf='docker exec -i openwaf-backend openwaf'
openwaf status
```

## Everyday commands

| Task | Command |
|---|---|
| Is it working? | `openwaf status`, `openwaf test` |
| What was blocked? | `openwaf logs`, `openwaf logs --tail` |
| Why was it blocked? | `openwaf explain <event id or IP>` |
| Fix a false positive | `openwaf exclusion add ...` (copy it from `explain`) |
| Monitor / block | `openwaf mode set monitor`, `openwaf site set <host> --mode block` |
| Block an IP | `openwaf ip block add 203.0.113.7` |
| Login brute force | `openwaf rate preset login --site <host>` |
| Who changed what? | `openwaf audit` |

## Options for every command

- `--json` - machine-readable output, for scripts: `openwaf --json logs --hours 1 | jq .`
- `--no-apply` (on changing commands) - only save `openwaf.yml`, do not load the rules yet. Run `openwaf apply` later.
- `-h` - help for any command: `openwaf rate add -h`.

Every command with every flag: [CLI reference](../reference/cli.md).
