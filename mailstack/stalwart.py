"""Stalwart configuration for the domain and IP demo deployments."""

import base64
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

SELECTOR = "mail1"


def upsert(kind, key, match_on, fields):
    return {"@type": "upsert", "object": kind, "matchOn": match_on, "value": {key: fields}}


def domain_plan(domain, password, signing_key, *, mailbox_name="info", primary=False, host=None):
    certificate = {"@type": "Manual"}
    if primary and host:
        certificate = {
            "@type": "Automatic",
            "acmeProviderId": "#acme",
            "subjectAlternativeNames": {host.removesuffix("." + domain): True},
        }
    plan = [
        upsert("Domain", "mail-domain", ["name"], {
            "name": domain,
            "certificateManagement": certificate,
            "dkimManagement": {"@type": "Manual"},
            "dnsManagement": {"@type": "Manual"},
            "subAddressing": {"@type": "Disabled"},
        }),
        upsert("Account", "initial-mailbox", ["name", "domainId"], {
            "@type": "User", "name": mailbox_name, "domainId": "#mail-domain",
            "description": mailbox_name,
            "credentials": {"0": {"@type": "Password", "secret": password}},
            "aliases": {"0": {"name": "postmaster", "domainId": "#mail-domain"}},
        }),
    ]
    if signing_key:
        plan.append(upsert("DkimSignature", "mail-rsa", ["domainId", "selector"], {
            "@type": "Dkim1RsaSha256", "selector": SELECTOR, "domainId": "#mail-domain",
            "privateKey": {"@type": "Text", "secret": signing_key},
        }))
    return plan


def bootstrap_plan(settings, password, signing_key, demo_tls=None):
    host = settings["mail_host"]
    identity = {"defaultHostname": host, "defaultDomainId": "#mail-domain"}
    if demo_tls:
        cert, private_key = demo_tls
        plan = [{"@type": "create", "object": "Certificate", "value": {"demo-tls": {
            "certificate": {"@type": "Text", "value": cert},
            "privateKey": {"@type": "Text", "secret": private_key},
        }}}]
        identity["defaultCertificateId"] = "#demo-tls"
        plan.append({"@type": "update", "object": "MtaStageRcpt", "value": {"allowRelaying": {"else": "false"}}})
    else:
        plan = [upsert("AcmeProvider", "acme", ["description"], {
            "description": "Mail HTTP-01",
            "directory": "https://acme-v02.api.letsencrypt.org/directory",
            "challengeType": "Http01",
            "contact": {settings["acme_email"]: True},
        })]
    plan.extend(domain_plan(settings["domain"], password, signing_key, mailbox_name=settings["mailbox_name"],
                            primary=True, host=None if demo_tls else host))
    plan.append({"@type": "update", "object": "SystemSettings", "value": identity})
    for name, protocol, port, implicit in (
        ("smtp", "smtp", 25, False), ("submission", "smtp", 587, False),
        ("submissions", "smtp", 465, True), ("imaps", "imap", 993, True),
        ("http-acme", "http", 8080, False),
    ):
        plan.append(upsert("NetworkListener", name, ["name"], {
            "name": name, "protocol": protocol, "bind": {f"[::]:{port}": True},
            "useTls": protocol != "http", "implicitTls": implicit,
        }))
    return plan


def make_demo_certificate(host):
    with TemporaryDirectory(prefix="webmail-cert-") as directory:
        certificate = Path(directory) / "cert.pem"
        key = Path(directory) / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
            "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
            "-keyout", str(key), "-out", str(certificate),
        ], check=True, capture_output=True)
        return certificate.read_text(), key.read_text()


def make_signing_key():
    private_key = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        check=True, capture_output=True,
    ).stdout
    public_key = subprocess.run(
        ["openssl", "pkey", "-pubout", "-outform", "DER"],
        input=private_key, check=True, capture_output=True,
    ).stdout
    return private_key.decode(), "v=DKIM1; k=rsa; p=" + base64.b64encode(public_key).decode()
