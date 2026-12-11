# Operations

Running OpenWAF day to day.

| Page | When |
|---|---|
| [Upgrade](upgrade.md) | A new version is out |
| [Backup and restore](backup-restore.md) | Before an upgrade, before moving servers |
| [Troubleshooting](troubleshooting.md) | 404 or 502 on every site, wrong IPs, a test that fails |
| [Performance](performance.md) | How much the WAF costs per request |

Quick health check at any time:

```sh
docker exec openwaf-backend openwaf status && docker exec openwaf-backend openwaf test
```
