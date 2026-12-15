"""Post-quantum edge invariants: hybrid TLS + internal mTLS, fail-closed.

These tests pin the CEILING-5 profile so a future edit cannot silently
drop the ML-KEM group, the admin mTLS gate, or the internal service-mTLS
legs from either the Caddy or the Envoy configuration.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent


def read(path: Path) -> str:
    return path.read_text() if path.exists() else ""


class TestPqEdge(unittest.TestCase):
    def test_root_caddyfile_pins_hybrid_curves(self):
        caddy = read(REPO / "Caddyfile")
        self.assertEqual(caddy.count("curves x25519mlkem768 x25519 secp256r1"), 2)

    def test_edge_caddyfile_hybrid_and_mtls(self):
        caddy = read(ROOT / "edge" / "Caddyfile")
        # Public + admin + customer vhosts pin the hybrid group first.
        self.assertGreaterEqual(caddy.count("curves x25519mlkem768 x25519 secp256r1"), 2)
        self.assertIn("mode require_and_verify", caddy)
        # Internal legs: service-mTLS with pinned PQ curves, no plain HTTP.
        self.assertEqual(caddy.count("tls_curves x25519mlkem768 x25519"), 2)
        self.assertEqual(caddy.count("tls_client_auth"), 2)
        self.assertEqual(caddy.count("tls_trust_pool"), 2)
        self.assertNotIn("reverse_proxy app-blue:3000", caddy)
        self.assertNotIn("app.internal:3000", caddy)
        # Own-edge definitive: no Octavia on the public path.
        self.assertIn("no Octavia amphorae", caddy)

    def test_envoy_variant_hybrid_and_mtls(self):
        envoy = read(ROOT / "edge" / "envoy.yaml")
        # Public, admin and all four blue/green upstream clusters pin
        # the hybrid group.
        self.assertEqual(envoy.count("ecdh_curves: [X25519MLKEM768, X25519, P-256]"), 6)
        self.assertIn("require_client_certificate: true", envoy)
        self.assertIn("require_client_certificate: false", envoy)
        self.assertEqual(envoy.count("tls_minimum_protocol_version: TLSv1_3"), 6)
        self.assertIn("client-rout_edge.crt", envoy)
        self.assertIn("admin-client-ca/chain.crt", envoy)
        self.assertIn("service-ca/chain.crt", envoy)
        # No private key material, only tmpfs paths.
        self.assertNotIn("PRIVATE KEY", envoy)

    def test_envoy_yaml_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml not available")
        doc = yaml.safe_load(read(ROOT / "edge" / "envoy.yaml"))
        listeners = doc["static_resources"]["listeners"]
        self.assertEqual([l["name"] for l in listeners], ["public_https", "admin_https"])
        clusters = doc["static_resources"]["clusters"]
        self.assertEqual([c["name"] for c in clusters],
                         ["app_blue", "app_green",
                          "rout_admin_blue", "rout_admin_green"])
        for cluster in clusters:
            self.assertIn("health_checks", cluster)
            self.assertIn("outlier_detection", cluster)
            self.assertIn("circuit_breakers", cluster)
        # Weights come from filesystem RDS declared per HCM
        # (Bootstrap.DynamicResources has no rds_config field;
        # real Envoy validate rejects it); admin is a unix socket.
        self.assertNotIn("dynamic_resources", doc)
        for listener in listeners:
            hcm = listener["filter_chains"][0]["filters"][0]["typed_config"]
            self.assertNotIn("request_headers_to_remove", hcm)
            self.assertEqual(hcm["rds"]["config_source"]["path_config_source"]["path"],
                             "/run/rout-envoy/rds.json")
        self.assertEqual(doc["admin"]["address"]["pipe"]["path"],
                         "/run/rout-envoy/admin.sock")

    def test_pki_edge_identity_allowlisted(self):
        pki = read(ROOT / "pki" / "rout-pki.sh")
        self.assertIn("rout_edge", pki)


if __name__ == "__main__":
    unittest.main()
