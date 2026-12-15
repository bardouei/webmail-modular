"""Deployment settings, DNS records and external health probes."""

import ipaddress
import json
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import urllib.request

from .stalwart import SELECTOR

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
FQDN = re.compile(rf"(?:{LABEL}\.)+{LABEL}")
REQUIRED = {"domain", "mail_host", "webmail_host", "public_ipv4", "acme_email"}
DEFAULTS = {
    "deployment": "domain",
    "additional_domains": [],
    "mailbox_name": "info",
    "ip_demo_http_port": 18080,
    "ip_demo_https_port": 8443,
    "roundcube_image": "roundcube/roundcubemail:1.7.7-apache",
    "web_mode": "standalone",
    "mail_bind_ipv4": "0.0.0.0",
    "webmail_proxy_port": 8098,
    "acme_proxy_port": 8099,
}
IDENTITY = ("deployment", "domain", "mail_host", "webmail_host", "acme_email", "mailbox_name")


def read_config(path):
    settings = json.loads(path.read_text())
    if not isinstance(settings, dict) or not REQUIRED <= settings.keys() or settings.keys() - REQUIRED - DEFAULTS.keys():
        raise ValueError("Required settings: " + ", ".join(sorted(REQUIRED))
                         + ". Optional settings: " + ", ".join(sorted(DEFAULTS)))
    settings = {**DEFAULTS, **settings}
    mailbox = settings["mailbox_name"]
    if not isinstance(mailbox, str) or not 1 <= len(mailbox) <= 64 or not re.fullmatch(
        r"[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)*", mailbox
    ) or mailbox == "postmaster":
        raise ValueError("Use a lowercase mailbox name distinct from the postmaster alias.")
    for field in ("domain", "mail_host", "webmail_host"):
        value = settings[field]
        if not isinstance(value, str) or len(value) > 253 or not FQDN.fullmatch(value):
            raise ValueError(f"{field} must be a lowercase DNS name.")
    domain = settings["domain"]
    hosts = {settings["mail_host"], settings["webmail_host"]}
    if len(hosts) != 2 or any(not host.endswith("." + domain) for host in hosts):
        raise ValueError("Use distinct mail and webmail subdomains under domain.")
    if not isinstance(settings["public_ipv4"], str):
        raise ValueError("public_ipv4 must be written as a string.")
    address = ipaddress.IPv4Address(settings["public_ipv4"])
    if not address.is_global or address.is_multicast:
        raise ValueError("public_ipv4 must be a public IPv4 address of the target server.")
    deployment = settings["deployment"]
    if deployment not in ("domain", "ip-demo"):
        raise ValueError("deployment must be domain or ip-demo.")
    domains = settings["additional_domains"]
    if not isinstance(domains, list) or any(not isinstance(item, str) or len(item) > 253
                                            or not FQDN.fullmatch(item) for item in domains):
        raise ValueError("additional_domains must be a list of lowercase DNS names.")
    if len(set(domains)) != len(domains) or domain in domains:
        raise ValueError("Email domains must be distinct.")
    contact = settings["acme_email"]
    if deployment == "domain" and (not isinstance(contact, str)
                                   or not re.fullmatch(r"[a-zA-Z0-9._%+-]+@" + FQDN.pattern, contact)):
        raise ValueError("Use a working external contact address for acme_email.")
    if deployment == "ip-demo" and (contact != "" or settings["web_mode"] != "external"
                                    or any(not name.endswith(".test") for name in [domain, *domains])):
        raise ValueError("ip-demo requires .test domains, external mode and an empty acme_email.")
    image = settings["roundcube_image"]
    if not isinstance(image, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./:@-]*", image):
        raise ValueError("Invalid roundcube_image reference.")
    if settings["web_mode"] not in ("standalone", "external"):
        raise ValueError("web_mode must be standalone or external.")
    if not isinstance(settings["mail_bind_ipv4"], str):
        raise ValueError("mail_bind_ipv4 must be an IPv4 string.")
    ipaddress.IPv4Address(settings["mail_bind_ipv4"])
    ports = [settings[field] for field in (
        "webmail_proxy_port", "acme_proxy_port", "ip_demo_http_port", "ip_demo_https_port",
    )]
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise ValueError("Proxy backend ports must be distinct integers from 1024 through 65535.")
    return settings


def domain_names(settings):
    return [settings["domain"], *settings.get("additional_domains", [])]


def normalize_state(installed):
    settings = {**DEFAULTS, **installed["config"]}
    keys = installed["dkim"]
    if isinstance(keys, str):
        keys = {settings["domain"]: keys}
    expected = set() if settings["deployment"] == "ip-demo" else set(domain_names(settings))
    if (not isinstance(keys, dict) or keys.keys() != expected
            or any(not isinstance(key, str) or not key.startswith("v=DKIM1;") for key in keys.values())):
        raise ValueError("Invalid saved DKIM records.")
    state = {"config": settings, "dkim": keys}
    if settings["deployment"] == "ip-demo":
        cert = installed.get("demo_ca")
        if not isinstance(cert, str) or not cert.startswith("-----BEGIN CERTIFICATE-----"):
            raise ValueError("The saved IP demo certificate is missing.")
        state["demo_ca"] = cert
    return state


def dns_answer(*query):
    output = subprocess.run(
        ["dig", "+time=3", "+tries=1", "+short", *query],
        check=True, capture_output=True, text=True, timeout=8,
    ).stdout
    return {line.rstrip(".") for line in output.splitlines() if line.strip()}


def check_address(settings):
    if settings["deployment"] == "ip-demo":
        return
    for field in ("mail_host", "webmail_host"):
        host = settings[field]
        if dns_answer(host, "A") != {settings["public_ipv4"]}:
            raise ValueError(f"{host} must have one A record pointing to {settings['public_ipv4']}.")
        if dns_answer(host, "AAAA"):
            raise ValueError(f"{host} publishes AAAA. This IPv4 module requires IPv4-only host records.")


def print_dns(settings, public_keys=None):
    if settings["deployment"] == "ip-demo":
        print(f"https://{settings['public_ipv4']}:{settings['ip_demo_https_port']}/webmail/")
        for domain in domain_names(settings):
            print(f"{settings['mailbox_name']}@{domain}")
        return

    host = settings["mail_host"]
    address = settings["public_ipv4"]
    public_keys = public_keys or {}
    print(f"{host}. 3600 IN A {address}")
    print(f"{settings['webmail_host']}. 3600 IN A {address}")
    print(f"; Set PTR at your IP provider: {address} -> {host}.")
    for domain in domain_names(settings):
        print(f"{domain}. 3600 IN MX 10 {host}.")
        print(f'{domain}. 3600 IN TXT "v=spf1 ip4:{address} -all"')
        print(f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=none"')
        public_key = public_keys.get(domain)
        if public_key:
            chunks = " ".join(f'"{public_key[index:index+200]}"' for index in range(0, len(public_key), 200))
            print(f"{SELECTOR}._domainkey.{domain}. 3600 IN TXT {chunks}")
        else:
            print(f"; DKIM record for {domain} will be printed after install.")


def dkim_public_key(txt):
    record = re.sub(r'"\s+"', "", txt).strip('"')
    fields = dict(field.strip().split("=", 1) for field in record.split(";") if "=" in field)
    return fields.get("p") if fields.get("v", "").lower() == "dkim1" else None


def check(settings, installed):
    check_address(settings)
    host = settings["mail_host"]
    address = settings["public_ipv4"]
    if settings["deployment"] == "ip-demo":
        with urllib.request.urlopen(f"https://{address}:{settings['ip_demo_https_port']}/webmail/", timeout=8) as response:
            if response.status != 200 or b"Roundcube" not in response.read(16384):
                print("CHECK IP webmail HTTPS did not return Roundcube.", file=sys.stderr)
                return 1
        print("OK IP webmail HTTPS")
        return 0
    checks = [("PTR", {record.lower() for record in dns_answer("-x", address)} == {host})]
    for domain in domain_names(settings):
        answers = dns_answer(domain, "MX")
        checks.append((f"{domain} MX", any(record.split()[-1].lower() == host for record in answers)))
        checks.append((f"{domain} SPF", any("v=spf1 " in record.lower() for record in dns_answer(domain, "TXT"))))
        checks.append((f"{domain} DMARC", any("v=dmarc1;" in record.lower()
                                             for record in dns_answer("_dmarc." + domain, "TXT"))))
        if installed and domain in installed["dkim"]:
            target = dkim_public_key(installed["dkim"][domain])
            keys = {dkim_public_key(key) for key in dns_answer(f"{SELECTOR}._domainkey.{domain}", "TXT")}
            checks.append((f"{domain} DKIM", target is not None and target in keys))

    context = ssl.create_default_context()
    issues = []
    for port in (25, 465, 587, 993):
        try:
            if port in (25, 587):
                with smtplib.SMTP(host, port, timeout=6) as smtp:
                    smtp.starttls(context=context)
            else:
                with socket.create_connection((host, port), timeout=6) as connection:
                    with context.wrap_socket(connection, server_hostname=host):
                        pass
            checks.append((f"{host}:{port} TLS", True))
        except (OSError, smtplib.SMTPException) as error:
            checks.append((f"{host}:{port} TLS", False))
            issues.append(str(error))
    try:
        with urllib.request.urlopen(
            f"https://{settings['webmail_host']}/", timeout=8, context=context
        ) as response:
            checks.append(("Webmail HTTPS", response.status == 200))
    except OSError as error:
        checks.append(("Webmail HTTPS", False))
        issues.append(str(error))

    for label, passed in checks:
        print(f"{'OK' if passed else 'CHECK'} {label}")
    for issue in issues:
        print(issue, file=sys.stderr)
    return 0 if all(passed for _, passed in checks) else 1


def caddy_sites(settings, docker_network=False):
    if settings["deployment"] == "ip-demo":
        raise ValueError("Use nginx-ip-config with the IP demo's frontend.")

    if docker_network:
        mail_backend = "webmail-stalwart:8080"
        web_backend = "webmail-roundcube:80"
    else:
        mail_backend = f"127.0.0.1:{settings['acme_proxy_port']}"
        web_backend = f"127.0.0.1:{settings['webmail_proxy_port']}"
    return f"""http://{settings['mail_host']} {{
    @challenge {{
        method GET
        path /.well-known/acme-challenge/*
    }}
    handle @challenge {{
        reverse_proxy {mail_backend}
    }}
    handle {{
        respond 404
    }}
}}

{settings['webmail_host']} {{
    reverse_proxy {web_backend}
}}"""


def nginx_ip_config(settings):
    if settings["deployment"] != "ip-demo":
        raise ValueError("nginx-ip-config applies to ip-demo.")
    address = settings["public_ipv4"]
    https_port = settings["ip_demo_https_port"]
    backend = settings["ip_demo_http_port"]
    return f"""server {{
    listen 80;
    server_name {address};

    location ^~ /.well-known/acme-challenge/ {{
        proxy_set_header Host $host;
        proxy_pass http://127.0.0.1:{backend};
    }}

    location /webmail {{
        return 308 https://{address}:{https_port}$request_uri;
    }}

    location / {{
        return 404;
    }}
}}"""
