import importlib.util
from pathlib import Path
import unittest
spec = importlib.util.spec_from_file_location("impact", Path(__file__).with_name("api-deployment-impact.py"))
impact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(impact)


class ImpactTests(unittest.TestCase):
    def test_operational_python_template_and_ci_only_skip_api(self):
        self.assertFalse(impact.requires_api(["apps/evt-api-go/operations/om02/lambda/insights.py", ".github/workflows/main.yml"]))

    def test_runtime_build_dependency_unknown_or_empty_deploy(self):
        for path in ("apps/evt-api-go/main.go", "apps/evt-api-go/Dockerfile", "apps/evt-api-go/go.mod", "apps/evt-api-go/internal/opsmonitor/publish.go", "scripts/deploy-api.sh", "unknown"):
            self.assertTrue(impact.requires_api(["apps/evt-api-go/operations/om02/lambda/insights.py", path]))
        self.assertTrue(impact.requires_api([]))

    def test_mac_recovery_only_correction_does_not_rebuild_api(self):
        paths = ['apps/evt-api-go/operations/managed-recovery.py', 'apps/evt-api-go/operations/test_managed_recovery.py', '.github/workflows/main.yml']
        self.assertFalse(impact.requires_api(paths))
        self.assertTrue(impact.requires_api(paths + ['apps/evt-api-go/main.go']))

    def test_standalone_tools_skip_but_shared_trust_and_dependencies_deploy(self):
        paths=['apps/evt-api-go/cmd/publish-portable/admission.go','apps/evt-api-go/cmd/mcp03-control/main.go']
        self.assertFalse(impact.requires_api(paths))
        for shared in ('apps/evt-api-go/internal/portabletrust/state.go','apps/evt-api-go/internal/connectorapp/config.go','apps/evt-api-go/go.mod','apps/evt-api-go/Dockerfile'):
            self.assertTrue(impact.requires_api(paths+[shared]))

    def test_additive_public_key_publication_does_not_restart_api(self):
        self.assertFalse(impact.requires_api(["keys/public/issuer-prod-2026-12-23.pub.pem", "trust/jwks.json", "scripts/make-jwks.mjs", "tests/issuer-jwks.test.mjs", ".github/workflows/publish.yml"]))
        self.assertTrue(impact.requires_api(["trust/jwks.json", "apps/evt-api-go/main.go"]))

    def test_fixed_owner_dispatch_correction_is_not_an_api_release(self):
        paths=['apps/evt-api-go/operations/mcp03-owner-dispatch.py',
               'apps/evt-api-go/operations/test_mcp03_owner_dispatch.py',
               'docs/operations/governed-signing-transition.md']
        self.assertFalse(impact.requires_api(paths))
        self.assertTrue(impact.requires_api(paths+['apps/evt-api-go/internal/portabletrust/transition.go']))

    def test_isolated_marketplace_harness_and_test_fixture_do_not_restart_api(self):
        paths=['apps/evt-api-go/operations/marketplace-synthetic-acceptance.py',
               'apps/evt-api-go/operations/test_marketplace_synthetic_acceptance.py',
               'apps/evt-api-go/internal/presentationaccess/marketplace_cases_test.go']
        self.assertFalse(impact.requires_api(paths))
        self.assertTrue(impact.requires_api(paths+['apps/evt-api-go/internal/presentationaccess/context.go']))


if __name__ == "__main__":
    unittest.main()
