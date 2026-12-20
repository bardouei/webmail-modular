"""Exercise both deployment modes using local fixtures without contacting a server."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mailstack import config


ROOT = Path(__file__).resolve().parents[1]


class ConfigurationTests(unittest.TestCase):
    def load(self, example="mail.example.json", **changes):
        settings = json.loads((ROOT / example).read_text())
        # The examples use a documentation-only IP. Validation needs a global address.
        settings["public_ipv4"] = "1.1.1.1"
        settings.update(changes)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text(json.dumps(settings))
            return config.read_config(path)

    def test_domain_defaults(self):
        settings = self.load()
        self.assertEqual(settings["mailbox_name"], "info")
        self.assertEqual(config.domain_names(settings), ["example.com"])

    def test_rejects_invalid_domain_settings(self):
        for bad in (
            {"mail_host": "mail.example.org"},
            {"webmail_host": "mail.example.com"},
            {"mailbox_name": "postmaster"},
            {"additional_domains": ["example.com"]},
            {"public_ipv4": "127.0.0.1"},
            {"unknown_field": True},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.load(**bad)

    def test_ports_are_distinct_nonprivileged_integers(self):
        for port in (8099, 80, 65536, True, "8098"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.load(webmail_proxy_port=port)

    def test_dns_uses_primary_mx_for_all_domains(self):
        settings = self.load(additional_domains=["second.example"])
        output = io.StringIO()
        with redirect_stdout(output):
            config.print_dns(settings)
        for domain in ("example.com", "second.example"):
            self.assertIn(f"{domain}. 3600 IN MX 10 mail.example.com.", output.getvalue())
            self.assertIn(f"_dmarc.{domain}.", output.getvalue())

    def test_caddy_uses_the_selected_network(self):
        settings = self.load(webmail_proxy_port=9001, acme_proxy_port=9002)
        local = config.caddy_sites(settings)
        self.assertIn("reverse_proxy 127.0.0.1:9001", local)
        self.assertIn("reverse_proxy 127.0.0.1:9002", local)
        docker = config.caddy_sites(settings, docker_network=True)
        self.assertIn("reverse_proxy webmail-stalwart:8080", docker)
        self.assertIn("reverse_proxy webmail-roundcube:80", docker)
        self.assertNotIn("127.0.0.1", docker)

    def test_demo_routes_are_separate(self):
        demo = self.load("mail.demo.example.json")
        nginx = config.nginx_ip_config(demo)
        self.assertIn("https://1.1.1.1:8443$request_uri", nginx)
        self.assertIn("proxy_pass http://127.0.0.1:18080", nginx)
        with self.assertRaises(ValueError):
            config.caddy_sites(demo)
        with self.assertRaises(ValueError):
            config.nginx_ip_config(self.load())

    def test_demo_rejects_live_domains(self):
        with self.assertRaises(ValueError):
            self.load("mail.demo.example.json", additional_domains=["example.org"])

    def test_saved_records_must_match_configured_domains(self):
        settings = self.load(additional_domains=["second.example"])
        record = "v=DKIM1; p=fixture"
        with self.assertRaises(ValueError):
            config.normalize_state({"config": settings, "dkim": {"example.com": record}})

    def test_legacy_record_assigned_to_primary_domain(self):
        record = "v=DKIM1; p=fixture"
        state = config.normalize_state({"config": self.load(), "dkim": record})
        self.assertEqual(state["dkim"], {"example.com": record})
