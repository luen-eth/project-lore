"""Fixed Lore maintenance helper, sent over the existing pinned-host SSH channel.

No user-controlled commands, URLs, scripts or package-manager flags are accepted.
The report path is read-only. Apply refreshes authenticated APT metadata and
revalidates every exact package before committing an upgrade-only transaction.
The module is importable for offline fixture tests (python3-apt is loaded lazily).
"""

import concurrent.futures
import fcntl
import hashlib
import stat
import json
import math
import os
import re
import signal
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_PACKAGES = 6000
MAX_ADVISORIES = 1500
MAX_JSON = 8 * 1024 * 1024
NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9-]{1,32})?$")
VERSION = re.compile(r"^[A-Za-z0-9.+:~_-]{1,180}$")
SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,120}\.service$")
ADVISORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,150}$")


class Refused(Exception):
    """Messages are fixed identifiers, never remote command output."""


def check_names(values, pattern, cap):
    if not isinstance(values, list) or len(values) > cap:
        raise Refused("invalid_policy")
    if any(not isinstance(v, str) or not pattern.fullmatch(v) for v in values):
        raise Refused("invalid_policy")
    return list(dict.fromkeys(values))


def distro():
    fields = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value.strip('"\'')
    ident, version = fields.get("ID", ""), fields.get("VERSION_ID", "")
    if ident in ("rhel", "almalinux", "rocky") and re.fullmatch(r"(?:9|10)(?:\.[0-9]+)?", version):
        return {"id": ident, "version": version, "ecosystem": ident + ":" + version, "backend": "rpm"}
    codename = fields.get("VERSION_CODENAME", "")
    if ident not in ("ubuntu", "debian") or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", codename):
        raise Refused("unsupported_distribution")
    if ident == "ubuntu" and re.fullmatch(r"[0-9]{2}\.[0-9]{2}", version):
        # The OSV ecosystem names Ubuntu's regular LTS archive separately
        # from Pro/ESM. Never assume an ESM entitlement or a Pro-only fix.
        lts = int(version[:2]) % 2 == 0 and version.endswith(".04")
        ecosystem = "Ubuntu:" + version + (":LTS" if lts else "")
    elif ident == "debian" and re.fullmatch(r"[0-9]{1,2}", version):
        ecosystem = "Debian:" + version
    else:
        raise Refused("unsupported_distribution_release")
    return {"id": ident, "version": version, "codename": codename, "ecosystem": ecosystem}


def security_origin(version, system):
    if version is None:
        return False
    for origin in version.origins:
        if not origin.trusted:
            continue
        if system["id"] == "ubuntu":
            if origin.origin == "Ubuntu" and origin.archive == system["codename"] + "-security":
                return True
        elif (origin.origin == "Debian" and origin.label == "Debian-Security"
              and origin.archive.endswith("-security")):
            return True
    return False


def inventory(cache, system):
    packages = []
    for package in cache:
        installed = package.installed
        if installed is None:
            continue
        candidate = package.candidate
        name = package.fullname
        if not NAME.fullmatch(name):
            raise Refused("invalid_installed_package")
        packages.append({
            "name": name,
            "version": installed.version,
            "source": installed.source_name,
            "source_version": installed.source_version,
            "candidate": candidate.version if candidate else None,
            "candidate_source_version": candidate.source_version if candidate else None,
            "trusted_security": security_origin(candidate, system),
        })
        if len(packages) > MAX_PACKAGES:
            raise Refused("inventory_limit_exceeded")
    return packages


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused("advisory_redirect_refused")


def osv(path, body=None):
    # Fixed HTTPS origin, no proxy credentials or owner-defined endpoints.
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request("https://api.osv.dev" + path, data=data,
                                 headers={"Content-Type": "application/json", "User-Agent": "Lore-security-pilot/1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=25) as response:
            raw = response.read(MAX_JSON + 1)
        if len(raw) > MAX_JSON:
            raise Refused("advisory_response_limit")
        return json.loads(raw)
    except (urllib.error.URLError, ValueError, TimeoutError):
        raise Refused("advisory_data_unavailable") from None


def cvss3(vector):
    """FIRST CVSS v3 base score. Unknown/malformed versions stay unknown.

    CVSS is owned by FIRST.Org, Inc.; algorithm used by permission under
    https://www.first.org/cvss/v3.1/specification-document . The report
    retains the vector alongside every calculated score.
    """
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        parts = vector.split("/")[1:]
        metrics = dict(p.split(":", 1) for p in parts)
        if len(metrics) != len(parts):
            return None
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[metrics["AV"]]
        ac = {"L": .77, "H": .44}[metrics["AC"]]
        changed = {"U": False, "C": True}[metrics["S"]]
        pr = ({"N": .85, "L": .68, "H": .5} if changed else {"N": .85, "L": .62, "H": .27})[metrics["PR"]]
        ui = {"N": .85, "R": .62}[metrics["UI"]]
        values = {"N": 0., "L": .22, "H": .56}
        isc = 1 - math.prod(1 - values[metrics[k]] for k in ("C", "I", "A"))
        impact = 7.52 * (isc - .029) - 3.25 * (isc - .02) ** 15 if changed else 6.42 * isc
        if impact <= 0:
            return 0.
        score = min((1.08 if changed else 1.) * (impact + 8.22 * av * ac * pr * ui), 10.)
        # Integer rounding avoids floating-point noise at an exact tenth.
        return math.ceil(round(score * 100000) / 10000) / 10
    except (KeyError, TypeError, ValueError):
        return None


def cvss4(vector):
    """Use the reference-compatible implementation for existing base vectors."""
    if not isinstance(vector, str) or not vector.startswith("CVSS:4.0/") or len(vector) > 512:
        return None
    try:
        from cvss import CVSS4
        score = float(CVSS4(vector).scores()[0])
        return score if math.isfinite(score) and 0 <= score <= 10 else None
    except Exception:
        # Missing optional module and malformed vectors require review.
        return None


def severity(record):
    scores = []
    for entry in record.get("severity", []):
        kind, vector = entry.get("type"), entry.get("score")
        score = cvss4(vector) if kind == "CVSS_V4" else cvss3(vector) if kind == "CVSS_V3" else None
        if score is not None:
            scores.append((score, vector))
    return max(scores, default=(None, None), key=lambda item: item[0] if item[0] is not None else -1)


def affected_fix(affected, installed, compare):
    """Return (affected, fix) using distro versions, never upstream semver."""
    for item in affected.get("ranges", []):
        if item.get("type") != "ECOSYSTEM":
            continue
        active = False
        for event in item.get("events", []):
            if "introduced" in event:
                active = event["introduced"] == "0" or compare(installed, event["introduced"]) >= 0
            elif "fixed" in event:
                if active and compare(installed, event["fixed"]) < 0:
                    return True, event["fixed"]
                active = False
            elif "last_affected" in event:
                if active and compare(installed, event["last_affected"]) <= 0:
                    return True, None
                active = False
            elif "limit" in event:
                if active and compare(installed, event["limit"]) < 0:
                    return True, None
                active = False
        if active:
            return True, None
    if installed in affected.get("versions", []):
        return True, None
    return False, None


def findings_for(packages, system, threshold, allowed, query, compare):
    sources = {}
    for package in packages:
        key = (package["source"], package["source_version"])
        sources.setdefault(key, []).append(package)
    keys = list(sources)
    documents, hits = {}, {}
    for start in range(0, len(keys), 100):
        chunk = keys[start:start + 100]
        reply = query("/v1/querybatch", {"queries": [
            {"package": {"ecosystem": system["ecosystem"], "name": name}, "version": version}
            for name, version in chunk]})
        results = reply.get("results", [])
        if len(results) != len(chunk):
            raise Refused("advisory_response_incomplete")
        for key, result in zip(chunk, results):
            if result.get("next_page_token"):
                raise Refused("advisory_pagination_requires_review")
            ids = [v.get("id", "") for v in result.get("vulns", [])]
            if any(not ADVISORY.fullmatch(ident) for ident in ids):
                raise Refused("invalid_advisory_id")
            hits[key] = ids
    unique = set(ident for ids in hits.values() for ident in ids)
    if len(unique) > MAX_ADVISORIES:
        raise Refused("advisory_count_limit")
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        pending = {executor.submit(query, "/v1/vulns/" + urllib.parse.quote(ident, safe="")): ident for ident in unique}
        for future in concurrent.futures.as_completed(pending):
            documents[pending[future]] = future.result()
    findings, targets = [], {}
    for (source, installed), ids in hits.items():
        for ident in ids:
            document = documents[ident]
            if document.get("withdrawn"):
                continue
            matches = [a for a in document.get("affected", [])
                       if a.get("package", {}).get("name") == source
                       and a.get("package", {}).get("ecosystem") == system["ecosystem"]]
            score, vector = severity(document)
            severity_source = ident if score is not None else None
            # Debian's tracker does not assign CVSS. If OSV has a linked
            # CVE vector, use it as a separately attributed severity source.
            if score is None:
                for alias in document.get("aliases", [])[:8]:
                    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,10}", alias):
                        continue
                    try:
                        related = documents.get(alias) or query("/v1/vulns/" + alias)
                        documents[alias] = related
                        score, vector = severity(related)
                    except Refused:
                        continue
                    if score is not None:
                        severity_source = alias
                        break
            for affected in matches:
                applies, fixed = affected_fix(affected, installed, compare)
                if not applies:
                    continue
                ready = []
                for package in sources[(source, installed)]:
                    name = package["name"]
                    if (score is not None and score >= threshold and fixed and VERSION.fullmatch(fixed)
                        and (name in allowed or name.split(":")[0] in allowed)
                        and package["trusted_security"] and package["candidate"]
                        and package["candidate_source_version"]
                        and compare(package["candidate"], package["version"]) > 0
                        and compare(package["candidate_source_version"], fixed) >= 0):
                        target = {k: package[k] for k in ("name", "version", "source", "source_version", "candidate", "candidate_source_version")}
                        target["fixed"] = fixed
                        targets[name] = target
                        ready.append(name)
                reason = ("severity_unavailable" if score is None else "below_threshold" if score < threshold
                          else "no_patch" if not fixed else "eligible" if ready else "package_or_origin_review")
                findings.append({"advisory": ident, "source": source, "installed_source_version": installed,
                                 "fixed_source_version": fixed, "cvss": score, "cvss_vector": vector,
                                 "severity_source": severity_source, "status": reason, "eligible_packages": ready,
                                 "url": "https://osv.dev/vulnerability/" + urllib.parse.quote(ident, safe="")})
                if len(findings) > 3000:
                    raise Refused("findings_limit")
    return findings, list(targets.values())


def service_health(names):
    results = {}
    for name in check_names(names, SERVICE, 32):
        result = subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", "--", name],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
        results[name] = result.returncode == 0
    return results


def secure_apt(apt_pkg):
    # Never inherit an owner's relaxed signature/replay policy for an
    # unattended job. Explicitly trusted/insecure source declarations are
    # refused too, because they override global authentication defaults.
    for name in ("APT::Get::AllowUnauthenticated", "Acquire::AllowInsecureRepositories",
                 "Acquire::AllowDowngradeToInsecureRepositories", "Acquire::AllowWeakRepositories"):
        if apt_pkg.config.find_b(name, False):
            raise Refused("insecure_apt_configuration")
        apt_pkg.config.set(name, "false")
    apt_pkg.config.set("Acquire::Check-Valid-Until", "true")
    apt_pkg.config.set("Acquire::Retries", "0")
    paths = [Path("/etc/apt/sources.list"), *Path("/etc/apt/sources.list.d").glob("*.list"),
             *Path("/etc/apt/sources.list.d").glob("*.sources")]
    for path in paths:
        if not path.exists():
            continue
        if path.stat().st_size > 1024 * 1024:
            raise Refused("source_configuration_limit")
        content = "\n".join(line.split("#", 1)[0] for line in path.read_text().splitlines()).lower()
        if re.search(r"(?:trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)\s*(?:=|:)\s*(?:yes|true|1)\b", content):
            raise Refused("insecure_apt_source")


def validate_targets(targets):
    if not isinstance(targets, list) or not 1 <= len(targets) <= 128:
        raise Refused("invalid_targets")
    seen = set()
    for item in targets:
        if not isinstance(item, dict) or not NAME.fullmatch(item.get("name", "")) or not NAME.fullmatch(item.get("source", "")):
            raise Refused("invalid_targets")
        if item["name"] in seen:
            raise Refused("duplicate_target")
        seen.add(item["name"])
        for field in ("version", "source_version", "candidate", "candidate_source_version", "fixed"):
            if not VERSION.fullmatch(item.get(field, "")):
                raise Refused("invalid_targets")


def apply_updates(request, apt, apt_pkg, system):
    if os.geteuid() != 0:
        raise Refused("package_update_requires_root")
    if system != request.get("system"):
        raise Refused("distribution_changed")
    targets = request.get("targets")
    validate_targets(targets)
    services = check_names(request.get("services", []), SERVICE, 32)
    if not services:
        raise Refused("health_checks_required")
    until = request.get("not_after", 0)
    if not isinstance(until, int) or not time.time() < until <= time.time() + 3600:
        raise Refused("maintenance_window_expired")
    secure_apt(apt_pkg)
    # Use a trusted root-owned lock path, no symlinks and no broad shell.
    lock = os.open("/run/lock/lore-security-updates.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = service_health(services)
        if not all(before.values()):
            raise Refused("pre_update_health_failed")
        cache = apt.Cache()
        if not cache.update():
            raise Refused("authenticated_metadata_refresh_failed")
        cache.open(None)
        selected = {}
        for target in targets:
            if target["name"] not in cache:
                raise Refused("package_changed_rescan")
            package = cache[target["name"]]
            installed, candidate = package.installed, package.candidate
            if (installed is None or candidate is None or package.is_inst_broken
                or installed.version != target["version"] or installed.source_name != target["source"]
                or installed.source_version != target["source_version"]
                or candidate.version != target["candidate"] or candidate.source_name != target["source"]
                or candidate.source_version != target["candidate_source_version"]
                or apt_pkg.version_compare(candidate.version, installed.version) <= 0
                or apt_pkg.version_compare(candidate.source_version, target["fixed"]) < 0
                or not security_origin(candidate, system)):
                raise Refused("candidate_changed_or_untrusted_rescan")
            if package._pkg.selected_state == apt_pkg.SELSTATE_HOLD:
                raise Refused("held_package_requires_review")
            selected[package.fullname] = target
            package.mark_install(auto_fix=False, auto_inst=False, from_user=False)
        changes = cache.get_changes()
        if cache.broken_count or len(changes) != len(selected):
            raise Refused("dependency_change_requires_review")
        for changed in changes:
            if (changed.fullname not in selected or not changed.is_installed
                or changed.marked_delete or changed.marked_downgrade or not changed.marked_upgrade
                or changed.candidate.version != selected[changed.fullname]["candidate"]):
                raise Refused("unapproved_package_change")
        if time.time() >= until:
            raise Refused("maintenance_window_expired")
        # APT authenticates downloads against the signed index. No force,
        # removal, downgrade, unattended reboot or custom maintainer script.
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        os.environ["NEEDRESTART_MODE"] = "l"
        apt_pkg.config.set("Dpkg::Options::", "--force-confold")
        # Losing the SSH channel must not terminate dpkg halfway through
        # a transaction. Lore treats a lost result as unknown and blocks
        # another automatic update until a fresh owner-reviewed report.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        if not cache.commit(allow_unauthenticated=False):
            raise Refused("package_transaction_failed")
        cache.open(None)
        versions = {name: cache[name].installed.version if cache[name].installed else None for name in selected}
        health = service_health(services)
        complete = all(versions[name] == target["candidate"] for name, target in selected.items())
        return {"status": "updated" if complete and all(health.values()) else "failed",
                "versions": versions, "services": health,
                "reboot_required": Path("/var/run/reboot-required").exists(),
                "checks": {"exact_versions": complete, "services_healthy": all(health.values()), "authenticated_apt": True}}
    finally:
        os.close(lock)


# RPM support consumes a short-lived owner-approved manifest of local
# packages. No package names, files or release URLs come from an agent.
RPM_DIR = Path("/etc/lore-maintenance/rpm")
RPM_FORMAT = "%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}"


def trusted_rpm_file(path):
    if path.resolve(strict=True) != path or not stat.S_ISREG(path.stat().st_mode):
        raise Refused("invalid_rpm_file")
    for part in [path, *path.parents]:
        info = part.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused("untrusted_rpm_file")
    return path


def rpm_command(*args, timeout=30):
    result = subprocess.run(["/usr/bin/rpm", *args], text=True, capture_output=True, timeout=timeout,
                            env=dict(os.environ, LC_ALL="C"), check=False)
    if result.returncode != 0:
        raise Refused("rpm_command_failed")
    return result.stdout.strip()


def rpm_installed(name):
    values = rpm_command("-q", "--qf", RPM_FORMAT + "\\n", name).splitlines()
    if len(values) != 1:
        raise Refused("rpm_requires_one_installed_version")
    return values[0]


def rpm_item(row):
    name = row["name"]
    if not NAME.fullmatch(name) or ":" in name or name == "kernel" or name.startswith("kernel-"):
        raise Refused("rpm_package_requires_review")
    digest = row["sha256"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise Refused("invalid_rpm_digest")
    path = trusted_rpm_file(RPM_DIR / (digest + ".rpm"))
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    if sha.hexdigest() != digest:
        raise Refused("rpm_file_changed")
    signatures = rpm_command("-Kv", str(path))
    if not re.search(r"Signature.*: OK", signatures) or "NOT OK" in signatures or "NOKEY" in signatures:
        raise Refused("signed_rpm_required")
    current = rpm_installed(name)
    candidate = rpm_command("-qp", "--qf", RPM_FORMAT, str(path))
    if current not in (row["installed"], candidate) or candidate != row["candidate"]:
        raise Refused("rpm_version_changed")
    if current.split()[:2] != candidate.split()[:2] or current.split()[0] != name:
        raise Refused("rpm_identity_changed")
    if rpm_command("-qp", "--qf", "[%{OBSOLETENAME}\\n]", str(path)):
        raise Refused("rpm_replacements_require_review")
    return {"name": name, "version": current, "candidate": candidate, "sha256": digest}


def rpm_report(request, system):
    manifest_path = trusted_rpm_file(RPM_DIR / "approved.json")
    if manifest_path.stat().st_size > 256 * 1024:
        raise Refused("rpm_manifest_limit")
    raw = manifest_path.read_bytes()
    plan = json.loads(raw)
    if plan.get("distribution") != system["ecosystem"] or not time.time() < plan["expires_at"] <= time.time() + 7 * 86400:
        raise Refused("rpm_manifest_expired_or_wrong_host")
    packages = plan["packages"]
    if not isinstance(packages, list) or not 1 <= len(packages) <= 128:
        raise Refused("invalid_rpm_manifest")
    allowed = check_names(request.get("packages", []), NAME, 128)
    threshold = request.get("threshold", 8.)
    if type(threshold) not in (float, int) or not 0 <= threshold <= 10:
        raise Refused("invalid_threshold")
    targets, findings, seen = [], [], set()
    for row in packages:
        if not ADVISORY.fullmatch(row["advisory"]) or row["name"] in seen:
            raise Refused("invalid_rpm_approval")
        seen.add(row["name"])
        target = rpm_item(row)
        score, vector = severity(row)
        state = ("already_current" if target["version"] == target["candidate"]
                 else "severity_unavailable" if score is None else "below_threshold" if score < threshold
                 else "eligible" if target["name"] in allowed else "package_or_origin_review")
        if state == "eligible":
            targets.append(target)
        findings.append({"source": row["name"], "advisory": row["advisory"], "cvss": score,
                         "cvss_vector": vector, "status": state, "fixed_source_version": target["candidate"]})
    return {"status": "report", "complete": True, "system": system, "observed_at": int(time.time()),
            "package_count": len(packages), "source": "owner-approved signed RPM bundle",
            "bundle_id": hashlib.sha256(raw).hexdigest(), "expires_at": plan["expires_at"],
            "findings": findings, "targets": targets, "services": service_health(request.get("services", []))}


def rpm_apply(request, system):
    if os.geteuid() != 0 or request.get("system") != system:
        raise Refused("rpm_host_changed")
    lock = os.open("/run/lock/lore-security-updates.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        report = rpm_report(request, system)
        if not report["targets"] or report["targets"] != request.get("targets") or report["bundle_id"] != request.get("bundle_id"):
            raise Refused("rpm_plan_changed")
        services = report["services"]
        if not services or not all(services.values()):
            raise Refused("pre_update_health_failed")
        paths = [str(RPM_DIR / (item["sha256"] + ".rpm")) for item in report["targets"]]
        # Check the entire transaction, without dependency fetching, forced
        # replacement, downgrade flags or an implicit second transaction.
        rpm_command("-U", "--test", *paths, timeout=120)
        now = time.time()
        if not now < request.get("not_after", 0) <= now + 3600 or report["expires_at"] <= now:
            raise Refused("maintenance_window_expired")
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        rpm_command("-U", *paths, timeout=360)
        health = service_health(list(services))
        exact = all(rpm_installed(t["name"]) == t["candidate"] for t in report["targets"])
        return {"status": "updated" if exact and all(health.values()) else "failed",
                "services": health, "checks": {"exact_versions": exact, "signed_bundle": True},
                "reboot_required": Path("/run/reboot-required").exists()}
    finally:
        os.close(lock)


def main(request):
    system = distro()
    if system.get("backend") == "rpm":
        if request.get("action") == "report":
            return rpm_report(request, system)
        if request.get("action") == "apply":
            return rpm_apply(request, system)
        raise Refused("unknown_action")
    import apt
    import apt_pkg
    apt_pkg.init()
    if request.get("action") == "apply":
        return apply_updates(request, apt, apt_pkg, system)
    if request.get("action") != "report":
        raise Refused("unknown_action")
    threshold = request.get("threshold", 8.)
    if not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or not 0 <= threshold <= 10:
        raise Refused("invalid_threshold")
    allowed = check_names(request.get("packages", []), NAME, 128)
    cache = apt.Cache()
    packages = inventory(cache, system)
    findings, targets = findings_for(packages, system, threshold, allowed, osv, apt_pkg.version_compare)
    return {"status": "report", "complete": True, "system": system, "observed_at": int(time.time()),
            "package_count": len(packages), "source": "https://api.osv.dev",
            "scope": "distribution archive packages; Pro/ESM, containers and application dependencies require separate review",
            "findings": findings, "targets": targets, "reboot_required": Path("/var/run/reboot-required").exists(),
            "services": service_health(request.get("services", []))}


def output(request):
    # Silence APT/progress and child processes at the descriptor level.
    # Only structured, bounded output crosses the SSH channel to Lore.
    saved = os.dup(1)
    try:
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
            try:
                result = main(request)
            except Refused as error:
                result = {"status": "failed", "error": str(error)}
            except ImportError:
                result = {"status": "failed", "error": "python3_apt_required"}
            except Exception:
                result = {"status": "failed", "error": "maintenance_helper_failed"}
            encoded = json.dumps(result, separators=(",", ":"), allow_nan=False).encode()
            if len(encoded) > MAX_JSON:
                encoded = b'{"status":"failed","error":"report_size_limit"}'
            os.write(saved, encoded)
    finally:
        os.close(saved)


if "request" in globals():
    output(request)
