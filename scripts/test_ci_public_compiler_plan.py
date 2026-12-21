"""Public compiler plan does not emit private graph data."""
import json
import unittest

from ci_public_compiler_plan import public_plan, REGISTRY


HOME = "/home/runner/.cargo"


def unit(name, dependencies=(), *, public=True, home=HOME):
    return {"pkg_id": f"{REGISTRY}#{name}@1.0.0" if public else "git+https://private.invalid/SECRET",
            "target": {"src_path": f"{home}/registry/src/index/{name}/src/lib.rs"},
            "features": ["std"], "mode": "build",
            "dependencies": [{"index": index, "extern_crate_name": "dep"} for index in dependencies]}


class PublicPlanTests(unittest.TestCase):
    def test_public_closure_and_portable_keys(self):
        graph = {"units": [unit("a"), unit("b", [0])]}
        plan = public_plan(graph, HOME)
        self.assertEqual(plan["registry_only_units"], 2)
        self.assertEqual(plan["candidate_roots"][0]["name"], "b")
        self.assertEqual(plan["candidate_roots"][0]["closure_units"], 2)
        relocated = {"units": [unit("a", home="/another"), unit("b", [0], home="/another")]}
        self.assertEqual(plan, public_plan(relocated, "/another"))

    def test_private_transitive_dependency_is_excluded(self):
        graph = {"units": [unit("a"), unit("private", public=False), unit("b", [1]), unit("c", [2])]}
        plan = public_plan(graph, HOME)
        self.assertEqual(plan["registry_only_units"], 1)
        self.assertEqual(plan["candidate_roots"][0]["name"], "a")
        self.assertNotIn("SECRET", json.dumps(plan))

    def test_outside_registry_and_invalid_edges_excluded(self):
        graph = {"units": [unit("a", home="/private"), unit("b", [99]), unit("c", [2])]}
        self.assertEqual(public_plan(graph, HOME)["registry_only_units"], 0)

    def test_feature_selection_changes_key(self):
        one = unit("a")
        two = {**one, "features": ["std", "serde"]}
        self.assertNotEqual(public_plan({"units": [one]}, HOME), public_plan({"units": [two]}, HOME))


if __name__ == "__main__":
    unittest.main()
