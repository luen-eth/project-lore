"""Pinned image maintenance for a locally configured, single-host target.

Run by Lore over the existing maintenance connection. The request selects a
pre-approved transition. Provider settings and credentials stay on the host.
"""
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG = Path("/etc/lore-maintenance/targets.json")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
DOCKER = "/usr/bin/docker"
MAX_DOCUMENT = 16 * 1024 * 1024


class Stop(Exception):
    """Only static status codes leave the server."""


def require(condition, code):
    if not condition:
        raise Stop(code)


def private_file(path, secret=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "invalid_local_path")
    for part in [path, *path.parents]:
        info = part.stat()
        require(info.st_uid == 0 and not info.st_mode & 0o022, "untrusted_local_file")
    require(stat.S_ISREG(path.stat().st_mode), "invalid_local_file")
    if secret:
        require(not path.stat().st_mode & 0o077, "private_file_permissions")
    return path


def command(*args, timeout=30):
    with tempfile.TemporaryFile() as output:
        try:
            subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                           check=True, timeout=timeout, cwd="/")
        except (OSError, subprocess.SubprocessError):
            raise Stop("provider_command_failed") from None
        require(output.tell() <= MAX_DOCUMENT, "provider_output_limit")
        output.seek(0)
        return output.read().decode().strip()


def choose_target(request, configs):
    matches = [t for t in configs if t["kind"] == request["kind"] and t["resource"] == request["resource"]]
    require(len(matches) == 1, "target_not_enrolled")
    t = matches[0]
    require(t["kind"] in ("docker_image", "dokploy_application"), "image_targets_only")
    require(all(DIGEST.fullmatch(t[k]) and request[k] == t[k] for k in ("current_ref", "candidate_ref"))
            and t["current_ref"] != t["candidate_ref"], "transition_not_allowed")
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?(?:/[a-z0-9][a-z0-9._-]*)+", t["image"]),
            "invalid_image")
    require(IDENT.fullmatch(t["service"]), "invalid_service")
    if t["kind"] == "docker_image":
        require(t["resource"] == t["image"] and IDENT.fullmatch(t["project"]), "project_mismatch")
    else:
        require(IDENT.fullmatch(t["resource"]), "invalid_application")
    return t


def catalog(image, key):
    command("/usr/local/bin/cosign", "verify", "--key", str(key), image, timeout=45)
    # Inspect a pre-staged image by immutable reference. Never start it to
    # collect its package list. Discard arbitrary metadata and file paths.
    local_id = command(DOCKER, "image", "inspect", "--format", "{{.Id}}", image)
    require(DIGEST.fullmatch(local_id), "missing_image")
    sbom = json.loads(command("/usr/local/bin/syft", "docker:" + image,
                              "-o", "cyclonedx-json", timeout=60))
    require(sbom.get("bomFormat") == "CycloneDX", "invalid_inventory")
    pending, components = list(sbom["components"]), []
    while pending:
        item = pending.pop()
        pending.extend(item.get("components", []))
        components.append({k: item[k] for k in ("type", "name", "version", "purl") if k in item})
        require(len(components) <= 300, "inventory_limit")
    require(components, "empty_inventory")
    components.sort(key=lambda row: json.dumps(row, sort_keys=True))
    result = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
    require(len(json.dumps(result).encode()) <= 256 * 1024, "inventory_limit")
    return result, local_id


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise Stop("provider_redirect")


class Target:
    def __init__(self, cfg):
        self.cfg = cfg
        self.service = cfg["service"]
        self.compose = cfg["kind"] == "docker_image"
        if self.compose:
            self.file = private_file(cfg["compose_file"])
            self.override = self.file.parent / ("lore-" + self.service + ".override.json")
            self.base = [DOCKER, "compose", "--project-directory", str(self.file.parent),
                         "-p", cfg["project"], "-f", str(self.file)]
            if self.override.exists() or self.override.is_symlink():
                private_file(self.override)
            else:
                raise Stop("enroll_existing_override_first")
        else:
            url = urllib.parse.urlsplit(cfg["api"])
            require(url.scheme == "https" and url.hostname and not url.username and not url.password
                    and not url.query and not url.fragment and url.path.rstrip("/") == "/api", "invalid_provider")
            self.api = cfg["api"].rstrip("/")
            self.key = private_file(cfg["api_key_file"], True).read_text().strip()
            require(self.key and "\n" not in self.key, "provider_not_configured")

    def configuration_id(self):
        if not self.compose:
            return self.service
        # Compose settings may change independently of the image override.
        # Carry only their digest, never the expanded environment.
        config = command(*self.base, "-f", str(self.override), "config", "--hash", self.service)
        require(config, "missing_compose_configuration")
        return hashlib.sha256(config.encode()).hexdigest()

    def provider(self, method, extra=None):
        data = {"applicationId": self.cfg["resource"]}
        url = self.api + "/application." + method
        body = None
        if method == "one":
            url += "?" + urllib.parse.urlencode(data)
        else:
            body = json.dumps(dict(data, **(extra or {}))).encode()
        req = urllib.request.Request(url, data=body, headers={"x-api-key": self.key,
                                                            "Content-Type": "application/json"})
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=12) as response:
            require(200 <= response.status < 300, "provider_rejected")
            if method == "one":
                return json.loads(response.read(1024 * 1024))

    def configured(self):
        if self.compose:
            doc = json.loads(private_file(self.override).read_text())
            image = doc["services"][self.service]["image"]
            require(doc == self.override_data(image), "unexpected_override")
            return image
        app = self.provider("one")
        require(app["applicationId"] == self.cfg["resource"] and app["appName"] == self.service
                and app["sourceType"] == "docker", "application_changed")
        require(not any(app.get(k) for k in ("username", "password", "registryUrl", "registryId")),
                "private_registry_requires_manual_rollout")
        return app["dockerImage"]

    def override_data(self, image):
        return {"services": {self.service: {"image": image}}}

    def change(self, expected, image):
        require(self.configured() == expected, "concurrent_change")
        if self.compose:
            with tempfile.NamedTemporaryFile("w", dir=self.file.parent, delete=False) as f:
                json.dump(self.override_data(image), f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(f.name, self.override)
            command(*self.base, "-f", str(self.override), "up", "-d", "--no-build", "--pull", "never",
                    "--no-deps", self.service, timeout=60)
        else:
            self.provider("saveDockerProvider", {"dockerImage": image, "username": None,
                                                "password": None, "registryUrl": None})
            self.provider("deploy")

    def healthy(self, image, local_id):
        if self.compose:
            ids = command(*self.base, "-f", str(self.override), "ps", "--all", "--quiet", self.service).splitlines()
        else:
            observed = command(DOCKER, "service", "inspect", "--format",
                               "{{.Spec.TaskTemplate.ContainerSpec.Image}}", self.service)
            if observed != image:
                return False
            ids = command(DOCKER, "ps", "--quiet", "--filter",
                          "label=com.docker.swarm.service.name=" + self.service).splitlines()
        if len(ids) != self.cfg["replicas"]:
            return False
        for container in ids:
            observed = command(DOCKER, "inspect", "--type", "container", "--format",
                               "{{.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", container)
            if observed != local_id + " running healthy":
                return False
        return True

    def wait(self, image, local_id):
        deadline = time.monotonic() + 90
        stable = 0
        while time.monotonic() < deadline:
            try:
                stable = stable + 1 if self.healthy(image, local_id) else 0
            except Stop:
                stable = 0
            if stable >= 3:
                return self.configured() == image
            time.sleep(3)
        return False


def transition(target, current, candidate, old_id, new_id):
    require(old_id != new_id, "unchanged_image")
    require(target.configured() == current and target.healthy(current, old_id), "baseline_changed_or_unhealthy")
    try:
        target.change(current, candidate)
        if target.wait(candidate, new_id):
            return "deployed"
    except Exception:
        pass
    # Never roll back over a concurrent third version. A transport error
    # alone cannot establish which version is serving traffic.
    try:
        if target.configured() != candidate:
            return "rollout_unknown"
        target.change(candidate, current)
        return "rolled_back" if target.wait(current, old_id) else "rollback_failed"
    except Exception:
        return "rollback_failed"


def run(request):
    require(os.geteuid() == 0, "maintenance_account_required")
    require(request["action"] in ("inventory", "deploy"), "invalid_action")
    cfg = choose_target(request, json.loads(private_file(CONFIG).read_text()))
    require(type(cfg["replicas"]) is int and 1 <= cfg["replicas"] <= 32, "invalid_replica_count")
    target = Target(cfg)
    key = private_file(cfg["public_key"])
    current, candidate = (cfg["image"] + "@" + cfg[k] for k in ("current_ref", "candidate_ref"))
    require(target.configured() == current, "baseline_changed")
    a, old_id = catalog(current, key)
    b, new_id = catalog(candidate, key)
    # Bind the reviewed package sets to both images and the local destination.
    binding = hashlib.sha256(json.dumps([cfg, key.read_text(), target.configuration_id(), old_id, new_id, a, b],
                                       sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if request["action"] == "inventory":
        return {"status": "inventory", "binding": binding, "current_sbom": a, "candidate_sbom": b}
    require(cfg.get("allow_rollout") is True and binding == request["binding"], "approval_changed")
    require(time.time() < request["not_after"], "approval_expired")
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    status = transition(target, current, candidate, old_id, new_id)
    return {"status": status}


def execute(request):
    try:
        with open("/run/lore-image-maintenance.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return run(request)
    except Stop as error:
        return {"status": "refused", "error": str(error)}
    except Exception:
        return {"status": "refused", "error": "check_host_configuration_and_tools"}


if "request" in globals():
    print(json.dumps(execute(request), separators=(",", ":")))
