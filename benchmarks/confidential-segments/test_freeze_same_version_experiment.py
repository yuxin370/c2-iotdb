import importlib.util
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("freeze_same_version_experiment.py")
SPEC = importlib.util.spec_from_file_location("freeze_same_version_experiment", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def test_canonical_hash_is_order_independent():
    assert MODULE.canonical_hash({"a": 1, "b": 2}) == MODULE.canonical_hash(
        {"b": 2, "a": 1}
    )


def test_tree_hash_uses_paths_and_content(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    for root in (first, second):
        (root / "lib").mkdir(parents=True)
        (root / "lib/library.jar").write_bytes(b"same")

    assert MODULE.tree_hash(first, ("lib",)) == MODULE.tree_hash(second, ("lib",))
    (second / "lib/library.jar").write_bytes(b"different")
    assert MODULE.tree_hash(first, ("lib",)) != MODULE.tree_hash(second, ("lib",))


def test_memory_size_reads_absolute_budget(tmp_path):
    environment = tmp_path / "datanode-env.sh"
    environment.write_text("export JAVA_HOME=/java\nMEMORY_SIZE=24G\n", encoding="utf-8")
    assert MODULE.memory_size(environment) == "24G"
