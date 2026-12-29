# SPDX-License-Identifier: Apache-2.0
"""The UI e2e stack (tests/e2e/docker-compose.ui.yml) re-creates the isolation of deploy/docker-compose.yml: the two
must not drift apart (review of #11, nit), or the e2e would test a setup nobody deploys."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
HARDENING = ("read_only", "tmpfs", "cap_drop", "security_opt", "mem_limit", "pids_limit")


class _Loader(yaml.SafeLoader):
    """Compose's merge tags (!override, !reset) read as plain values."""


def _plain(loader: yaml.SafeLoader, node: yaml.Node) -> object:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return loader.construct_scalar(node)  # type: ignore[arg-type]


for _tag in ("!override", "!reset"):
    _Loader.add_constructor(_tag, _plain)


def compose(path: str) -> dict:
    return yaml.load((ROOT / path).read_text(), Loader=_Loader)  # a SafeLoader subclass


def test_ui_container_hardening_is_the_same_in_deploy_and_e2e():
    deploy = compose("deploy/docker-compose.yml")["services"]["openwaf-ui"]
    e2e = compose("tests/e2e/docker-compose.ui.yml")["services"]["ui"]
    for key in HARDENING:
        assert key in deploy and deploy[key] == e2e.get(key), key
    assert deploy["read_only"] is True and deploy["cap_drop"] == ["ALL"]
    assert all(port.startswith("127.0.0.1:") for port in deploy["ports"] + e2e["ports"])
    assert deploy["networks"] == ["openwaf-ui"]  # local mode: the UI's own network (its published port) only


def test_the_api_is_a_unix_socket_shared_with_the_ui_only():
    """No network between the UI and the backend: on the Traefik network (public mode) a container named or aliased
    like the backend would otherwise receive the UI's requests and the API token (Docker's DNS answers from the
    network that sorts first; a network-qualified name can be taken by an alias too)."""
    deploy = compose("deploy/docker-compose.yml")
    backend, ui = deploy["services"]["openwaf-backend"], deploy["services"]["openwaf-ui"]
    env = dict(item.split("=", 1) for item in backend["environment"])
    assert env["OPENWAF_LISTEN_SOCKET"] == "${OPENWAF_LISTEN_SOCKET-/run/openwaf/api.sock}"
    assert "openwaf-sockets:/run/openwaf" in backend["volumes"]
    assert backend["networks"] == ["traefik"]  # not on the UI's network: nothing to connect to there
    assert ui["volumes"] == ["openwaf-sockets:/run/openwaf:ro"]
    volume = deploy["volumes"]["openwaf-sockets"]["driver_opts"]
    assert volume["type"] == "tmpfs" and "uid=999" in volume["o"]
    nginx = (ROOT / "ui" / "nginx" / "default.conf").read_text()
    assert "proxy_pass http://unix:/run/openwaf/api.sock;" in nginx
    assert "proxy_pass http://unix:/run/openwaf/mcp.sock;" in nginx
    code = "\n".join(line.split("#", 1)[0] for line in nginx.splitlines())
    assert "resolver" not in code and "openwaf-backend" not in code and "openwaf-api" not in code
    e2e = compose("tests/e2e/docker-compose.ui.yml")
    e2e_backend = e2e["services"]["backend"]
    assert "OPENWAF_LISTEN_SOCKET=/run/openwaf/api.sock" in e2e_backend["environment"]
    assert "openwaf-sockets:/run/openwaf" in e2e_backend["volumes"] and "networks" not in e2e_backend
    assert e2e["services"]["ui"]["volumes"] == ui["volumes"]
    assert e2e["volumes"] == deploy["volumes"]


def test_public_mode_override():
    """deploy/docker-compose.ui-public.yml: Traefik labels on the UI (the e2e UI extends exactly this service)."""
    public = compose("deploy/docker-compose.ui-public.yml")["services"]
    ui = public["openwaf-ui"]
    assert ui["networks"] == ["openwaf-ui", "traefik"]
    labels = dict(item.split("=", 1) for item in ui["labels"])
    assert labels["traefik.enable"] == "true"
    assert labels["traefik.docker.network"] == "${TRAEFIK_NETWORK:-traefik}"
    domain = "${OPENWAF_UI_DOMAIN:?"
    for router in ("openwaf-ui", "openwaf-ui-http"):  # the domain is required: no router for an empty Host
        assert labels[f"traefik.http.routers.{router}.rule"].startswith("Host(`" + domain)
        assert labels[f"traefik.http.routers.{router}.service"] == "openwaf-ui"
    assert labels["traefik.http.routers.openwaf-ui.tls"] == "true"
    assert labels["traefik.http.routers.openwaf-ui.tls.certresolver"] == "${OPENWAF_UI_CERTRESOLVER:-letsencrypt}"
    assert labels["traefik.http.routers.openwaf-ui.middlewares"] == (
        "openwaf-ui-allow,openwaf-ui-hsts${OPENWAF_UI_MIDDLEWARES:+,${OPENWAF_UI_MIDDLEWARES}}"
    )
    # an empty allowlist would refuse everybody (or break the router): empty = every address
    assert labels["traefik.http.middlewares.openwaf-ui-allow.ipallowlist.sourcerange"] == (
        "${OPENWAF_UI_ALLOW_IPS:-0.0.0.0/0,::/0}"
    )
    assert labels["traefik.http.middlewares.openwaf-ui-hsts.headers.stsseconds"] == "31536000"
    assert labels["traefik.http.routers.openwaf-ui-http.middlewares"] == "openwaf-ui-https"
    assert labels["traefik.http.middlewares.openwaf-ui-https.redirectscheme.scheme"] == "https"
    assert labels["traefik.http.services.openwaf-ui.loadbalancer.server.port"] == "8080"
    assert public["openwaf-backend"]["environment"] == [
        "OPENWAF_UI_DOMAIN=${OPENWAF_UI_DOMAIN:?set OPENWAF_UI_DOMAIN in .env (the dashboard's domain)}"
    ]
    # an older UI image (proxying by container name) refuses to start in public mode
    entrypoint = ui["entrypoint"]
    assert entrypoint[:2] == ["/bin/sh", "-c"]
    assert "grep -q 'proxy_pass http://unix:/run/openwaf/api.sock;' /etc/nginx/conf.d/default.conf" in entrypoint[2]
    assert "exit 1" in entrypoint[2] and entrypoint[2].endswith("exec nginx -g 'daemon off;'")
    assert "proxy_pass http://unix:/run/openwaf/api.sock;" in (ROOT / "ui" / "nginx" / "default.conf").read_text()
    e2e = compose("tests/e2e/docker-compose.ui.yml")["services"]["ui"]
    assert e2e["extends"] == {"file": "../../deploy/docker-compose.ui-public.yml", "service": "openwaf-ui"}


def _released_version() -> str:
    import re

    match = re.search(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(), re.M)
    assert match, "CHANGELOG.md has no released version"
    return match.group(1)


def test_versions_are_consistent_for_the_release():
    """The backend package, the UI package, the CHANGELOG and the images deploy/docker-compose.yml pulls."""
    import json
    import re

    version = _released_version()
    pyproject = (ROOT / "backend" / "pyproject.toml").read_text()
    assert re.search(r'^version = "' + re.escape(version) + '"$', pyproject, re.M)
    assert json.loads((ROOT / "ui" / "package.json").read_text())["version"] == version
    services = compose("deploy/docker-compose.yml")["services"]
    assert services["openwaf-backend"]["image"] == f"ghcr.io/zeeemughal/openwaf-backend:{version}"
    assert services["openwaf-ui"]["image"] == f"ghcr.io/zeeemughal/openwaf-ui:{version}"
    assert "build" not in services["openwaf-backend"] and "build" not in services["openwaf-ui"]


def test_build_from_source_override():
    override = compose("deploy/docker-compose.build.yml")["services"]
    assert override == {"openwaf-backend": {"build": "../backend"}, "openwaf-ui": {"build": "../ui"}}


def test_images_are_pushed_only_from_tag_jobs():
    for name, image in (("backend-image.yml", "openwaf-backend"), ("ui-image.yml", "openwaf-ui")):
        workflow = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text())
        assert workflow["permissions"] == {"contents": "read"}
        assert workflow["env"]["IMAGE"] == f"ghcr.io/zeeemughal/{image}"
        for job_name, job in workflow["jobs"].items():
            writes = job.get("permissions", {}).get("packages") == "write"
            pushes = any(str((step.get("with") or {}).get("push", "")).lower() == "true" for step in job["steps"])
            on_tags = job.get("if") == "startsWith(github.ref, 'refs/tags/v')"
            assert writes == pushes == on_tags, (name, job_name)


# docs review of #14, M1: every setting the docs tell users to put in .env must reach the backend
def test_every_backend_variable_is_passed_on_by_the_compose_file():
    import re

    from openwaf import settings as settings_module

    read = set(re.findall(r'"(OPENWAF_[A-Z_]+)"', Path(settings_module.__file__).read_text()))
    assert {"OPENWAF_TEST_URL", "OPENWAF_MCP_HTTP", "OPENWAF_LISTS_UPDATE_INTERVAL"} <= read
    environment = compose("deploy/docker-compose.yml")["services"]["openwaf-backend"]["environment"]
    passed = {item.split("=", 1)[0] for item in environment}
    assert read - passed == set()
    for item in environment:  # .env decides; unset = the backend's default (empty values are treated as unset)
        assert item.split("=", 1)[1].startswith("${"), item


def test_the_backend_joins_the_engine_key_group():
    """OPENWAF_ENGINE_KEY_GID: the backend must be in the group to give the key file to it; unset = its own gid 999."""
    backend = compose("deploy/docker-compose.yml")["services"]["openwaf-backend"]
    assert backend["group_add"] == ["${OPENWAF_ENGINE_KEY_GID:-999}"]
    assert "OPENWAF_ENGINE_KEY_GID=${OPENWAF_ENGINE_KEY_GID:-}" in backend["environment"]


def test_empty_variables_mean_the_default(monkeypatch):
    from openwaf.settings import Settings

    for name in (
        "OPENWAF_LISTS_UPDATE_INTERVAL",
        "OPENWAF_LISTEN_PORT",
        "OPENWAF_DATA",
        "OPENWAF_MCP_HOST",
        "OPENWAF_API",
    ):
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("OPENWAF_LISTEN_HOST", "openwaf-api")
    s = Settings.from_env()
    assert (s.lists_update_interval, s.listen_port, s.data_dir) == (86400.0, 8080, "/data")
    assert s.mcp_host == "openwaf-api" and s.api_enabled is False


def test_engine_pcre_limits_can_be_set_and_match_the_e2e_engine():
    """Issue #30: the image's 100000 skipped CRS rules on large WordPress posts; the e2e engine runs the default."""
    engine = compose("deploy/docker-compose.yml")["services"]["openwaf-engine"]["environment"]
    e2e = compose("tests/e2e/docker-compose.yml")["services"]["waf"]["environment"]
    for name in ("MODSEC_PCRE_MATCH_LIMIT", "MODSEC_PCRE_MATCH_LIMIT_RECURSION"):
        assert f"{name}=${{{name}:-1000000}}" in engine, name
        assert f"{name}=1000000" in [v.split("#")[0].strip() for v in e2e], name


def test_engine_body_limits_can_be_set_and_default_to_the_images():
    engine = compose("deploy/docker-compose.yml")["services"]["openwaf-engine"]["environment"]
    for name, image_default in (("MODSEC_REQ_BODY_NOFILES_LIMIT", "131072"), ("MODSEC_REQ_BODY_LIMIT", "13107200"),
                                ("MODSEC_ARGUMENTS_LIMIT", "1000")):  # fmt: skip
        assert f"{name}=${{{name}:-{image_default}}}" in engine, name


def test_the_engine_key_directory_is_mounted_on_its_own():
    """The backend writes the key into a subdirectory of Traefik's dynamic configuration directory: mounted as a
    directory (a single-file bind mount goes stale when the key file is replaced), required (no silent default that
    Traefik cannot see), and the middleware reads it by path - never the key itself."""
    backend = compose("deploy/docker-compose.yml")["services"]["openwaf-backend"]
    mounts = [v for v in backend["volumes"] if v.endswith(":/engine-key")]
    assert mounts == ["${OPENWAF_KEY_DIR:?set OPENWAF_KEY_DIR in .env - see docs (engine key)}:/engine-key"]
    assert "OPENWAF_ENGINE_KEY_FILE=${OPENWAF_ENGINE_KEY_FILE:-/engine-key/engine-key}" in backend["environment"]
    dynamic = yaml.safe_load((ROOT / "deploy" / "dynamic" / "openwaf.yml").read_text())
    options = dynamic["http"]["middlewares"]["openwaf"]["plugin"]["openwaf"]
    assert options["engineKeyFile"].endswith("/openwaf/engine-key") and "engineKey" not in options
    e2e = compose("tests/e2e/docker-compose.yml")["services"]["backend"]
    assert "./run/dynamic/openwaf:/engine-key" in e2e["volumes"]
