#!/usr/bin/env python3
"""Install and operate the modular webmail stack."""

import argparse
import fcntl
import getpass
import json
import os
import secrets
import subprocess
import sys
import tarfile
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import BadZipFile

from mailstack.backup import VOLUMES, extract_archive, package_archive
from mailstack.config import (
    IDENTITY, caddy_sites, check, check_address, dns_answer, domain_names, nginx_ip_config,
    normalize_state, print_dns, read_config,
)
from mailstack.stalwart import bootstrap_plan, domain_plan, make_demo_certificate, make_signing_key

ROOT = Path(__file__).resolve().parent
STATE = ROOT / ".state"
INSTALLED = STATE / "installed.json"
INITIALIZING = STATE / "initializing.json"
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME", "webmail-modular")


def compose(settings, *args, extra_env=None, **kwargs):
    env = {
        **os.environ,
        "MAIL_HOST": settings["mail_host"],
        "WEBMAIL_HOST": settings["webmail_host"],
        "ACME_EMAIL": settings["acme_email"],
        "MAIL_BIND_IPV4": settings["mail_bind_ipv4"],
        "WEBMAIL_PROXY_PORT": str(settings["webmail_proxy_port"]),
        "ACME_PROXY_PORT": str(settings["acme_proxy_port"]),
        "ROUNDCUBE_IMAGE": settings["roundcube_image"],
        "WEBMAIL_PUBLIC_IPV4": settings["public_ipv4"],
        "WEBMAIL_DEMO_HTTP_PORT": str(settings["ip_demo_http_port"]),
        "WEBMAIL_DEMO_HTTPS_PORT": str(settings["ip_demo_https_port"]),
        **(extra_env or {}),
    }
    command = ["docker", "compose", "--project-directory", str(ROOT), "-p", PROJECT,
               "-f", str(ROOT / "compose.yaml")]
    if settings["deployment"] == "ip-demo":
        command.extend(("-f", str(ROOT / "compose.demo.yaml"), "--profile", "standalone"))
    elif settings["web_mode"] == "external":
        command.extend(("-f", str(ROOT / "compose.external.yaml")))
    else:
        command.extend(("--profile", "standalone"))
    return subprocess.run([*command, *args], env=env, check=True, **kwargs)


def project_volumes():
    result = subprocess.run(
        ["docker", "volume", "ls", "--quiet", "--filter", f"label=com.docker.compose.project={PROJECT}"],
        check=True, capture_output=True, text=True,
    )
    return set(result.stdout.split())


@contextmanager
def operation():
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE / "operation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def save_state(settings, dkim, demo_ca=None):
    saved = {"config": settings, "dkim": dkim}
    if demo_ca:
        saved["demo_ca"] = demo_ca
        path = STATE / "demo-ca.pem"
        if not path.is_file() or path.read_text() != demo_ca:
            temporary = STATE / "demo-ca.tmp"
            temporary.write_text(demo_ca)
            temporary.chmod(0o644)
            temporary.replace(path)
    temporary = STATE / "installed.tmp"
    temporary.write_text(json.dumps(saved) + "\n")
    temporary.replace(INSTALLED)


def get_installed(settings, allow_runtime_changes=False, required=False):
    if not INSTALLED.is_file():
        if required:
            raise ValueError("Install or restore this deployment first.")
        return None
    installed = normalize_state(json.loads(INSTALLED.read_text()))
    previous = installed["config"]
    if any(previous[key] != settings[key] for key in IDENTITY):
        raise ValueError("Domain, mailbox name, service names and ACME email belong to the installed deployment.")
    if not allow_runtime_changes and previous != settings:
        raise ValueError("Run install to apply the updated runtime settings first.")
    return installed


def compose_services(settings):
    if settings["deployment"] == "ip-demo" or settings["web_mode"] == "standalone":
        return ("stalwart", "roundcube", "caddy")
    return ("stalwart", "roundcube")


def up(settings):
    compose(settings, "up", "-d", *compose_services(settings))


@contextmanager
def recovery(settings):
    credential = secrets.token_urlsafe(32)
    try:
        compose(settings, "--profile", "setup", "up", "-d", "--wait", "--wait-timeout", "90", "recovery",
                extra_env={"STALWART_RECOVERY_ADMIN": f"bootstrap-admin:{credential}"})
        yield credential
    finally:
        compose(settings, "--profile", "setup", "rm", "-s", "-f", "recovery")


def run_admin(settings, credential, *args, **kwargs):
    return compose(settings, "--profile", "setup", "run", "--rm", "--no-deps", "-T",
                   "-e", "STALWART_URL=http://recovery:8080", "-e", "STALWART_USER=bootstrap-admin",
                   "-e", "STALWART_PASSWORD", "cli", *args,
                   extra_env={"STALWART_PASSWORD": credential}, **kwargs)


def read_passwords(domains, passwords_stdin, mailbox_name):
    supplied = json.load(sys.stdin) if passwords_stdin else None
    if not passwords_stdin and not sys.stdin.isatty():
        raise ValueError("Run install in a terminal to enter the mailbox passwords.")
    if passwords_stdin and not isinstance(supplied, dict):
        raise ValueError("Pass a JSON object mapping domains to passwords.")
    passwords = {}
    for domain in domains:
        if passwords_stdin:
            password = supplied.get(domain)
        else:
            password = getpass.getpass(f"Password for {mailbox_name}@{domain}: ")
            if password != getpass.getpass("Repeat password: "):
                raise ValueError("Passwords must match.")
        if not isinstance(password, str) or len(password) < 16:
            raise ValueError(f"Enter a password of at least 16 characters for {mailbox_name}@{domain}.")
        passwords[domain] = password
    return passwords


def apply_plan(settings, credential, plan):
    payload = "".join(json.dumps(line) + "\n" for line in plan)
    try:
        run_admin(settings, credential, "apply", "--stdin", input=payload, text=True, capture_output=True)
    except subprocess.CalledProcessError as error:
        details = (error.stderr or "") + (error.stdout or "")
        labels = [label for label in ("AcmeProvider", "Domain", "Account", "DkimSignature", "SystemSettings",
                                      "Certificate", "MtaStageRcpt", "NetworkListener")
                  if f"failed to upsert {label}".lower() in details.lower()]
        if labels:
            print("Failed configuration object: " + ", ".join(labels), file=sys.stderr)
        raise


@contextmanager
def pause_stalwart(settings):
    was_running = "stalwart" in running_services(settings)
    if was_running:
        print("Pausing SMTP and IMAP for this administrative operation.", file=sys.stderr)
    try:
        compose(settings, "stop", "stalwart")
        yield
    finally:
        if was_running:
            compose(settings, "up", "-d", "stalwart")


def provision_new(settings, passwords_stdin):
    if compose(settings, "ps", "-a", "-q", "stalwart", capture_output=True, text=True).stdout.strip():
        raise ValueError("Stalwart already exists without local deployment state.")
    if INITIALIZING.exists():
        if json.loads(INITIALIZING.read_text()) != settings:
            raise ValueError("An incomplete installation exists with different settings.")
    elif project_volumes():
        raise ValueError("Existing volumes have no installation state. Recover the deployment before proceeding.")

    domains = domain_names(settings)
    passwords = read_passwords(domains, passwords_stdin, settings["mailbox_name"])
    pending = STATE / "initializing.tmp"
    pending.write_text(json.dumps(settings) + "\n")
    pending.replace(INITIALIZING)
    demo = settings["deployment"] == "ip-demo"
    tls = make_demo_certificate(settings["mail_host"]) if demo else None
    keys = {}
    with recovery(settings) as credential:
        for index, domain in enumerate(domains):
            secret, public = (None, None) if demo else make_signing_key()
            plan = (bootstrap_plan(settings, passwords[domain], secret, tls) if index == 0
                    else domain_plan(domain, passwords[domain], secret, mailbox_name=settings["mailbox_name"]))
            apply_plan(settings, credential, plan)
            if public:
                keys[domain] = public
    save_state(settings, keys, tls[0] if tls else None)
    INITIALIZING.unlink(missing_ok=True)
    return keys


def prepare(settings, passwords_stdin=False):
    if settings["deployment"] != "domain":
        raise ValueError("Only domain deployments can be prepared without publishing mail ports.")
    with operation():
        installed = get_installed(settings, allow_runtime_changes=True)
        if installed:
            if domain_names(installed["config"]) != domain_names(settings):
                raise ValueError("Use install to add domains to an existing deployment.")
            keys = installed["dkim"]
        else:
            compose(settings, "config", "--quiet")
            keys = provision_new(settings, passwords_stdin)
    print_dns(settings, keys)


def install(settings, passwords_stdin=False):
    check_address(settings)
    demo = settings["deployment"] == "ip-demo"
    if not demo and {record.lower() for record in dns_answer("-x", settings["public_ipv4"])} != {settings["mail_host"]}:
        print("Set a matching PTR at the IP provider before production use.", file=sys.stderr)
    with operation():
        installed = get_installed(settings, allow_runtime_changes=True)
        domains = domain_names(settings)
        compose(settings, "config", "--quiet")
        if installed:
            previous = installed["config"]
            if f"{PROJECT}_stalwart_data" not in project_volumes():
                raise ValueError("Stalwart data is missing. Use a verified backup to recover it.")
            existing = domain_names(previous)
            if set(existing) - set(domains):
                raise ValueError("Removing an installed domain requires explicit mailbox migration and cleanup.")
            new = [domain for domain in domains if domain not in existing]
            keys = installed["dkim"]
            ca = installed.get("demo_ca")
            if new:
                passwords = read_passwords(new, passwords_stdin, settings["mailbox_name"])
                with pause_stalwart(previous), recovery(previous) as credential:
                    for domain in new:
                        secret, public = (None, None) if demo else make_signing_key()
                        apply_plan(previous, credential,
                                   domain_plan(domain, passwords[domain], secret, mailbox_name=settings["mailbox_name"]))
                        existing.append(domain)
                        if public:
                            keys[domain] = public
                        save_state({**previous, "additional_domains": existing[1:]}, keys, ca)
            if not demo and previous["web_mode"] == "standalone" and settings["web_mode"] == "external":
                compose(settings, "--profile", "standalone", "stop", "caddy")
            save_state(settings, keys, ca)
            up(settings)
            INITIALIZING.unlink(missing_ok=True)
            print_dns(settings, keys)
            return

        keys = provision_new(settings, passwords_stdin)
        up(settings)
        print_dns(settings, keys)


def running_services(settings):
    result = compose(settings, "ps", "--services", "--status", "running", capture_output=True, text=True)
    return sorted(set(result.stdout.split()) & set(compose_services(settings)))


def admin(settings, arguments):
    if not arguments:
        raise ValueError("Provide a Stalwart CLI operation, for example: admin query Account.")
    auth_flags = {"--url", "--user", "--password", "--api-key", "--auth", "--client-id", "--debug", "--insecure", "-k"}
    if any(argument.partition("=")[0] in auth_flags for argument in arguments):
        raise ValueError("The admin command uses its own private recovery endpoint and credentials.")
    with operation():
        get_installed(settings, required=True)
        with pause_stalwart(settings), recovery(settings) as credential:
            run_admin(settings, credential, *arguments)


def backup(settings, destination):
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Choose a new backup filename.")
    with operation(), TemporaryDirectory(prefix="webmail-backup-") as folder:
        installed = get_installed(settings, required=True)
        if f"{PROJECT}_stalwart_data" not in project_volumes():
            raise ValueError("Stalwart data is missing.")
        payload = Path(folder) / "volumes.tar.gz"
        compose(settings, "--profile", "maintenance", "pull", "archive")
        running = running_services(settings)
        if running:
            print("Pausing the running services for a consistent backup.", file=sys.stderr)
        try:
            compose(settings, "stop", *compose_services(settings))
            with payload.open("xb") as output:
                compose(settings, "--profile", "maintenance", "run", "--rm", "--no-deps", "-T", "archive",
                        "--create", "--gzip", "--file=-", "--directory=/volumes", *VOLUMES, stdout=output)
        finally:
            if running:
                compose(settings, "up", "-d", *running)
        package_archive(destination, payload, installed)
    print(f"Backup saved at {destination}")


def restore(settings, source):
    check_address(settings)
    with operation(), TemporaryDirectory(prefix="webmail-restore-") as folder:
        payload = Path(folder) / "volumes.tar.gz"
        saved = extract_archive(source, payload)
        if (any(saved["config"].get(key) != settings[key] for key in IDENTITY)
                or set(domain_names(saved["config"])) != set(domain_names(settings))):
            raise ValueError("Mode, domains, service names and ACME email must match the backup.")
        if INSTALLED.exists() or INITIALIZING.exists() or project_volumes() or compose(
            settings, "--profile", "*", "ps", "-a", "-q", capture_output=True, text=True
        ).stdout.strip():
            raise ValueError("Restore needs a new deployment without existing containers or volumes.")

        try:
            with payload.open("rb") as data:
                compose(settings, "--profile", "maintenance", "run", "--rm", "--no-deps", "-T", "archive",
                        "--extract", "--gzip", "--numeric-owner", "--same-permissions", "--file=-",
                        "--directory=/volumes", stdin=data)
            save_state(settings, saved["dkim"], saved.get("demo_ca"))
        except BaseException:
            # These target volumes were absent before this restore.
            allowed = {f"{PROJECT}_{name}" for name in VOLUMES}
            created = sorted(project_volumes() & allowed)
            if created:
                subprocess.run(["docker", "volume", "rm", *created], check=True)
            raise
        up(settings)
        print_dns(settings, saved["dkim"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "mail.json")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("dns", "check", "nginx-ip-config"):
        commands.add_parser(name)
    for name in ("prepare", "install"):
        commands.add_parser(name).add_argument("--passwords-stdin", action="store_true",
                                               help="Read domain-to-password JSON directly from stdin.")
    commands.add_parser("proxy-config").add_argument("--docker-network", action="store_true")
    for name in ("compose", "admin"):
        commands.add_parser(name).add_argument("args", nargs=argparse.REMAINDER)
    for name in ("backup", "restore"):
        commands.add_parser(name).add_argument("archive", type=Path)
    args = parser.parse_args()

    try:
        settings = read_config(args.config)
        if args.command == "dns":
            installed = get_installed(settings, allow_runtime_changes=True)
            print_dns(settings, installed["dkim"] if installed else None)
        elif args.command == "install":
            install(settings, args.passwords_stdin)
        elif args.command == "prepare":
            prepare(settings, args.passwords_stdin)
        elif args.command == "check":
            return check(settings, get_installed(settings, allow_runtime_changes=True))
        elif args.command == "proxy-config":
            print(caddy_sites(settings, args.docker_network))
        elif args.command == "nginx-ip-config":
            print(nginx_ip_config(settings))
        elif args.command == "backup":
            backup(settings, args.archive)
        elif args.command == "restore":
            restore(settings, args.archive)
        elif args.command == "admin":
            admin(settings, args.args)
        else:
            compose(settings, *args.args)
    except subprocess.CalledProcessError as error:
        # A rejected provisioning plan may contain passwords or private keys.
        if error.stderr and args.command in {"prepare", "install"}:
            print("Setup failed. Check Docker and DNS. Secret-bearing output was suppressed.", file=sys.stderr)
        else:
            print(f"A command exited with status {error.returncode}.", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired, BadZipFile, tarfile.TarError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
