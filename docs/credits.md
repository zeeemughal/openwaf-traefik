# Credits

OpenWAF for Traefik is licensed under the [Apache License 2.0](https://github.com/zeeemughal/openwaf-traefik/blob/main/LICENSE).
See also [NOTICE](https://github.com/zeeemughal/openwaf-traefik/blob/main/NOTICE).

## Software it runs

Downloaded by you at runtime as official images, unmodified, not included in this repository:

| Project | License |
|---|---|
| [OWASP ModSecurity Core Rule Set Docker image](https://github.com/coreruleset/modsecurity-crs-docker) (`owasp/modsecurity-crs`) | Apache-2.0 |
| [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | Apache-2.0 |
| [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) | Apache-2.0 |
| [Traefik](https://traefik.io) | MIT |
| [nginx](https://nginx.org) | BSD-2-Clause |

`engine/waf-vhosts.conf` is derived from the `httpd-vhosts.conf` shipped in the `owasp/modsecurity-crs` image
(Apache-2.0); the only change is that proxy connections to the backend are reused.

Parts of `backend/` (config model ideas, the rule generator, the audit log collector, the country / Tor / VPN list
handling, the per-site country rules and the ModSecurity linter) are derived from
[OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) (Apache-2.0), by the same author.

## IP lists

Downloaded by each installation (`openwaf lists update`), never bundled:

| List | Source | License |
|---|---|---|
| Country database (default) | [ip-location-db](https://github.com/sapics/ip-location-db) `user-country` | Public domain (PDDL) |
| Country database (optional) | [IP Geolocation by DB-IP](https://db-ip.com), IP to Country Lite | CC BY 4.0 |
| Tor exit nodes | [Tor Project](https://check.torproject.org/torbulkexitlist) | Public list |
| VPN and datacenter ranges | [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) | MIT |
| Crawler allowances | Google and Bing published crawler IP ranges | Published by the operators |
| iCloud Private Relay | Apple iCloud Private Relay egress ranges | Published by Apple |

## Documentation

Built with [MkDocs](https://www.mkdocs.org) (BSD-2-Clause) and
[Material for MkDocs](https://squidfunk.github.io/mkdocs-material/) (MIT).

## Trademarks

"Traefik" is a trademark of Traefik Labs. OpenWAF for Traefik is an independent project, not affiliated with or
endorsed by Traefik Labs, the OWASP Foundation or the ModSecurity / Core Rule Set projects.
