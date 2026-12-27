"""scripts/run_minipilot.py: các episode phải chạy cùng một đường controller với CLI (container), không lệch sang local."""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_minipilot_runs_every_episode_through_the_container_controller(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("run_minipilot", os.path.join(ROOT, "scripts", "run_minipilot.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    calls = []
    monkeypatch.setattr(mod, "run_episode", lambda **kw: calls.append(kw) or {})
    monkeypatch.setattr(mod, "DEFAULT_OUT_DIR", str(tmp_path))
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    mod.main()
    assert len(calls) == 9 and {c.get("controller_mode") for c in calls} == {"container"}
