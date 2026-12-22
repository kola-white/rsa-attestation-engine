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


if __name__ == "__main__":
    unittest.main()
