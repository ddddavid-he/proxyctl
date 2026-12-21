import importlib.util
import pathlib
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


credentials = load("compose_credentials", ROOT / "deploy/compose/credential_stage.py")


class ComposeContractTests(unittest.TestCase):
    def test_stack_has_closed_runtime_and_expected_services(self):
        text = (ROOT / "deploy/compose/compose.yaml").read_text()
        for service in ("mihomo:", "hysteria-gateway:", "ikev2-policy:", "strongswan:"):
            self.assertIn(service, text)
        self.assertIn("pull_policy: never", text)
        self.assertIn("network_mode: host", text)
        self.assertIn("read_only: true", text)
        self.assertIn("no-new-privileges:true", text)
        self.assertNotIn("privileged: true", text)
        self.assertNotIn("ports:", text)
        self.assertNotIn("image: latest", text)
        self.assertIn("HOME: /run/private-proxy", text)
        self.assertIn("SAFE_PATHS: /run/private-proxy", text)

    def test_runtime_image_is_digest_pinned_and_strongswan_is_exact(self):
        text = (ROOT / "deploy/compose/Dockerfile.runtime").read_text()
        self.assertRegex(text.splitlines()[0], r"^FROM debian@sha256:[0-9a-f]{64}$")
        lock = (ROOT / "deploy/ikev2/packages.lock").read_text()
        versions = dict(line.split("=", 1) for line in lock.splitlines() if "=" in line)
        self.assertIn("libstrongswan", versions)
        version = versions["libstrongswan"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+-\d+\+deb13u\d+$")
        self.assertIn(f"ARG STRONGSWAN_VERSION={version}", text.splitlines())
        for package in (
            "libstrongswan", "strongswan-libcharon", "charon-systemd", "strongswan-swanctl",
            "libcharon-extauth-plugins", "libstrongswan-extra-plugins",
            "libstrongswan-standard-plugins",
        ):
            with self.subTest(package=package):
                self.assertEqual(versions[package], version)
                self.assertIn(package + "=${STRONGSWAN_VERSION}", text.split())
        self.assertIn("       python3 \\\n", text)
        self.assertNotIn("python3-minimal", text)

    def test_credential_stage_rejects_non_regular_input(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "bad").mkdir()
            previous = credentials.SOURCE
            previous_target = credentials.TARGET_ROOT
            credentials.SOURCE = source
            credentials.TARGET_ROOT = root / "target"
            try:
                with self.assertRaisesRegex(RuntimeError, "not a regular file"):
                    credentials.stage("test", ("bad",))
            finally:
                credentials.SOURCE = previous
                credentials.TARGET_ROOT = previous_target

    def test_gateway_release_includes_compose_assets(self):
        release = load("release_for_compose", ROOT / "scripts/release/release.py")
        destinations = {destination for _, destination, _ in release.ROLE_SPECS["gateway"]["extra_files"]}
        self.assertIn("compose/compose.yaml", destinations)
        self.assertIn("deploy/traffic/traffic.py", destinations)
        self.assertIn("docs/traffic-accounting.md", destinations)
        self.assertIn("private-proxy-traffic.service", release.ROLE_SPECS["gateway"]["units"])
        self.assertIn("deploy/compose/credential_stage.py", destinations)
        self.assertIn("deploy/compose/run_strongswan.py", destinations)
        self.assertIn("deploy/hysteria-gateway/render_hysteria_gateway.py", destinations)
        self.assertEqual(release.ROLE_SPECS["gateway"]["extra_upstreams"], [("hysteria-linux-arm64", "hysteria")])

    def test_mihomo_launcher_creates_runtime_directory_before_render(self):
        text = (ROOT / "deploy/compose/run_mihomo.py").read_text()
        mkdir = text.index("RUNTIME.mkdir(")
        render = text.index('str(APP / "proxyctl"), "render"')
        self.assertLess(mkdir, render)


if __name__ == "__main__":
    unittest.main()
