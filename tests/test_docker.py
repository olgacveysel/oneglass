"""The Docker image and the Compose demo: safe defaults, pinned versions, files that exist. Docker
itself is not needed; the stack was checked by hand with docker compose up."""

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")


def compose() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    return data


def services() -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = compose()["services"]
    return found


def test_the_demo_runs_oneglass_prometheus_and_grafana() -> None:
    assert set(services()) == {"oneglass", "prometheus", "grafana"}
    assert "version" not in compose()  # obsolete in the Compose specification


def test_every_port_is_published_on_localhost_only() -> None:
    ports = [port for service in services().values() for port in service.get("ports", [])]
    assert ports
    assert all(str(port).startswith("127.0.0.1:") for port in ports), ports


def test_every_image_has_an_exact_version() -> None:
    images = [s["image"] for s in services().values() if "image" in s]
    images += re.findall(r"^FROM\s+(\S+)", DOCKERFILE, re.M)
    images += re.findall(r"--from=(\S+:\S+)", DOCKERFILE)  # uv, copied in
    assert images
    for image in images:
        tag = image.rsplit(":", 1)[-1] if ":" in image else ""
        assert re.match(r"v?\d+\.\d+\.\d+", tag), f"{image} has no exact version"


def test_the_image_uses_the_uv_version_ci_uses() -> None:
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    [pinned] = re.findall(r'version: "(\d+\.\d+\.\d+)"', ci)
    assert f"ghcr.io/astral-sh/uv:{pinned}" in DOCKERFILE


def test_the_image_does_not_run_as_root() -> None:
    users = re.findall(r"^USER\s+(\S+)", DOCKERFILE, re.M)
    assert users
    assert users[-1] not in ("root", "0", "0:0")


def test_the_image_installs_exactly_the_lock_file_without_dev_tools() -> None:
    syncs = re.findall(r"uv sync[^\n]*", DOCKERFILE)
    assert syncs
    assert all("--locked" in s and "--no-dev" in s for s in syncs), syncs


def test_oneglass_runs_locked_down() -> None:
    oneglass = services()["oneglass"]
    assert oneglass["read_only"] is True
    assert oneglass["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in oneglass["security_opt"]
    assert "--demo" in oneglass["command"]


def test_the_image_says_when_it_is_healthy() -> None:
    # in the image, not only in the demo: docker run and other compose files get it too
    assert re.search(r"^HEALTHCHECK\b[^\n]*\\\n\s+CMD \[\"python\"", DOCKERFILE, re.M)
    assert "urlopen('http://127.0.0.1:8080/'" in DOCKERFILE


def test_files_the_stack_mounts_exist() -> None:
    for name, service in services().items():
        for volume in service.get("volumes", []):
            source = str(volume).split(":")[0]
            if source.startswith("."):
                assert (ROOT / source).exists(), f"{name} mounts {source}, which does not exist"


def test_prometheus_scrapes_oneglass() -> None:
    config = yaml.safe_load((ROOT / "docker" / "prometheus.yml").read_text(encoding="utf-8"))
    [job] = config["scrape_configs"]
    assert job["static_configs"] == [{"targets": ["oneglass:8080"]}]


def test_grafana_gets_the_dashboard_where_the_provisioning_example_looks() -> None:
    provider = yaml.safe_load((ROOT / "grafana" / "provisioning.yaml").read_text(encoding="utf-8"))
    folder = provider["providers"][0]["options"]["path"]
    mounts = [str(v) for v in services()["grafana"]["volumes"]]
    assert f"./grafana/oneglass.json:{folder}/oneglass.json:ro" in mounts
    assert any(m.startswith("./grafana/provisioning.yaml:") for m in mounts)


def test_grafana_asks_for_no_login_and_phones_nowhere() -> None:
    env = services()["grafana"]["environment"]
    assert env["GF_AUTH_ANONYMOUS_ENABLED"] == "true"
    assert env["GF_AUTH_ANONYMOUS_ORG_ROLE"] == "Viewer"
    assert env["GF_AUTH_DISABLE_LOGIN_FORM"] == "true"
    assert env["GF_PLUGINS_PREINSTALL_DISABLED"] == "true"
    assert env["GF_ANALYTICS_REPORTING_ENABLED"] == "false"
    assert env["GF_ANALYTICS_CHECK_FOR_UPDATES"] == "false"


def test_the_build_context_leaves_out_what_the_image_does_not_need() -> None:
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    for name in (".venv", ".git", "*.local.yaml", "tests"):
        assert name in ignored, name


def workflow() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    return data


def test_only_main_publishes_the_image_and_only_after_every_check() -> None:
    jobs = workflow()["jobs"]
    publish = jobs["publish"]
    assert publish["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert set(publish["needs"]) == set(jobs) - {"publish"}
    assert workflow()["permissions"] == {"contents": "read"}
    for name, job in jobs.items():
        pushes = [
            s
            for s in job["steps"]
            if s.get("with", {}).get("push") is True or "docker push" in s.get("run", "")
        ]
        writes = job.get("permissions", {}).get("packages") == "write"
        assert (name == "publish") == bool(pushes) == writes, name


def test_every_action_has_an_exact_version() -> None:
    steps = [s for job in workflow()["jobs"].values() for s in job["steps"]]
    for action in [s["uses"] for s in steps if "uses" in s]:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@v\d+\.\d+\.\d+", action), action


def runs(job: str) -> list[str]:
    return [s.get("run", "") for s in workflow()["jobs"][job]["steps"]]


def test_ci_smoke_tests_the_image_it_builds_and_the_one_it_pushes() -> None:
    assert "sh docker/smoke-test.sh oneglass:ci" in runs("docker")
    publish = runs("publish")
    smoke = next(i for i, r in enumerate(publish) if "smoke-test.sh" in r)
    push = next(i for i, r in enumerate(publish) if "docker push" in r)
    assert smoke < push  # tested, then pushed: the same loaded image
    for job in ("docker", "publish"):
        steps = workflow()["jobs"][job]["steps"]
        build = next(s for s in steps if "build-push-action" in s.get("uses", ""))
        assert build["with"]["load"] is True and build["with"]["push"] is False


def test_the_smoke_test_wants_the_demo_gaps_and_a_healthy_web_view() -> None:
    script = (ROOT / "docker" / "smoke-test.sh").read_text(encoding="utf-8")
    assert "check --demo > /dev/null" in script
    assert '[ "$code" -eq 1 ] || exit 1' in script  # the demo's planted gaps: not 0, not 2
    assert "serve --demo" in script and "Health.Status" in script


def test_the_demo_answers_to_the_name_prometheus_scrapes() -> None:
    config = yaml.safe_load((ROOT / "docker" / "prometheus.yml").read_text(encoding="utf-8"))
    [target] = config["scrape_configs"][0]["static_configs"][0]["targets"]
    command = services()["oneglass"]["command"]
    assert command[command.index("--allowed-host") + 1] == target.split(":")[0]
