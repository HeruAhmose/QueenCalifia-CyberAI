"""Inert startup-boundary tests; no product module, network, DB or engine import.

Real candidate AST functions are compiled into a namespace of harmless spies.
This intentional seam tests decisions and construction, not live qualification.
"""
from __future__ import annotations

import ast
import collections
import concurrent.futures
import os
import threading
import types
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def tree(path):
    return ast.parse((ROOT / path).read_text(encoding="utf-8"))


def item(path, name, parent=None):
    nodes = tree(path).body
    if parent:
        nodes = next(x for x in nodes if isinstance(x, ast.ClassDef) and x.name == parent).body
    return next(x for x in nodes if isinstance(x, ast.FunctionDef) and x.name == name)


def extract(path, names, namespace, parent=None):
    nodes = []
    for name in names:
        n = item(path, name, parent)
        n.decorator_list = []
        nodes.append(n)
    future = ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)
    code = ast.fix_missing_locations(ast.Module(body=[future, *nodes], type_ignores=[]))
    exec(compile(code, str(ROOT / path), "exec"), namespace)
    return namespace


def denied(*args, **kwargs):
    raise AssertionError("forbidden side effect attempted")


class Recorder:
    def __init__(self):
        self.calls = []

    def record(self, name):
        def f(*args, **kw):
            self.calls.append((name, args, kw))
        return f


def log():
    return types.SimpleNamespace(info=lambda *a, **k: None, warning=lambda *a, **k: None)


def policy():
    # This module is only a pure constant and function; reject changes that
    # could make executing the test itself perform an unintended side effect.
    source = tree("core/startup_authority.py")
    assert all(isinstance(n, (ast.Expr, ast.ImportFrom, ast.Assign, ast.FunctionDef))
               for n in source.body)
    assert not any(isinstance(n, ast.Import) for n in ast.walk(source))
    assert all(n.module == "__future__" for n in ast.walk(source)
               if isinstance(n, ast.ImportFrom))
    assert all(isinstance(n.func, ast.Name) and n.func.id == "frozenset"
               for n in ast.walk(source) if isinstance(n, ast.Call))
    ns = {}
    exec(compile(source, "core/startup_authority.py", "exec"), ns)
    return ns["startup_activation_allowed"]


def fake_threading():
    return types.SimpleNamespace(RLock=threading.RLock, Event=threading.Event, Thread=denied)


def fake_os(env):
    return types.SimpleNamespace(environ=dict(env), path=os.path, getpid=lambda: 123)


def test_policy_rejects_all_claimed_startup_authority():
    allow = policy()
    for capability in ("autonomy", "threat_feed_scheduler", "mesh_maintenance", "quantum_vault", "invalid"):
        for claimed in (True, False, None, "AUTHORIZED", 1, object()):
            assert allow(capability, requested=claimed) is False


def test_autonomy_production_and_invalid_flags_never_start():
    path = "core/autonomy_loop.py"
    scenarios = ("", "0", "false", "no", "off", "1", "true", "yes", "on", "invalid")
    for prod in ("", "0", "1"):
        for requested in scenarios:
            for interval in ("", "0", "-2", "invalid", "120"):
                env = {"QC_PRODUCTION": prod, "QC_AUTONOMY_ENABLED": requested,
                       "QC_AUTONOMY_LOCALHOST_SCAN_SECONDS": interval,
                       "QC_AUTONOMY_AUTHORIZED": "AUTHORIZED",
                       "QC_AUTONOMY_QUALIFIED": "1"}
                ns = extract(path, ["_autonomy_requested", "_autonomy_enabled",
                                    "_localhost_scan_interval_seconds", "start_autonomy_loop"], {
                    "os": fake_os(env), "startup_activation_allowed": policy(),
                    "logger": log(), "threading": fake_threading(), "Path": denied,
                    "get_db": denied, "uuid": types.SimpleNamespace(uuid4=denied),
                })
                assert ns["_autonomy_enabled"]() is False
                assert ns["_localhost_scan_interval_seconds"]() == (120 if interval == "120" else 0)
                ns["start_autonomy_loop"]()


def test_threat_constructor_and_explicit_scheduler_cannot_start():
    for prod in ("", "0", "1"):
        for flag in ("", "0", "1", "invalid", "true", "false"):
            for argument in (None, True, False, "AUTHORIZED"):
                rec = Recorder()
                env = fake_os({"QC_PRODUCTION": prod, "QC_THREAT_INTEL_AUTO_SYNC": flag,
                               "QC_THREAT_INTEL_AUTHORIZED": "AUTHORIZED"})
                ns = extract("engines/threat_intel_auto.py", ["__init__", "start_scheduler"], {
                    "os": env, "threading": fake_threading(), "uuid": uuid,
                    "startup_activation_allowed": policy(), "logger": log(),
                    "_db_default_path": lambda: "not-opened.sqlite",
                }, parent="ThreatIntelEngine")
                obj = types.SimpleNamespace(
                    _init_db=rec.record("passive_schema"), _load_persisted_state=rec.record("passive_load"),
                    _register_default_feeds=denied, _default_http_get=denied,
                    start_scheduler=denied, _scheduler_loop=denied,
                )
                ns["__init__"](obj, auto_start=argument, load_default_feeds=False)
                assert [v[0] for v in rec.calls] == ["passive_schema", "passive_load"]
                assert obj._scheduler_thread is None and obj._auto_start is False
                ns["start_scheduler"](obj)
                assert obj._scheduler_thread is None and obj._auto_start is False


def test_mesh_constructor_and_concurrent_maintenance_requests_are_inert():
    rec = Recorder()
    def pool(*args, **kwargs):
        rec.calls.append(("passive_executor_object", args, kwargs))
        return types.SimpleNamespace(submit=denied)
    ns = extract("core/tamerian_mesh.py", ["__init__", "start_background_maintenance"], {
        "threading": fake_threading(), "uuid": uuid, "logger": log(),
        "startup_activation_allowed": policy(), "ThreadPoolExecutor": pool,
        "deque": collections.deque, "defaultdict": collections.defaultdict,
        "_utcnow_dt": lambda: None, "BoundedDict": lambda *args: {}, "MAX_CORRELATED_SOURCES": 10,
    }, parent="TamerianSecurityMesh")
    obj = types.SimpleNamespace(
        _build_mesh_topology=lambda: None, _load_default_signatures=list,
        _load_attack_patterns=list, _self_healing_loop=denied, _ioc_cleanup_loop=denied,
    )
    ns["__init__"](obj)
    assert [v[0] for v in rec.calls] == ["passive_executor_object"]
    assert obj._healing_active is False
    assert obj._healing_thread is None and obj._ioc_cleanup_thread is None
    # Only test harness threads execute denial checks. No application worker does.
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(lambda _: ns["start_background_maintenance"](obj), range(32)))
    assert obj._healing_active is False
    assert obj._healing_thread is None and obj._ioc_cleanup_thread is None


def test_backend_selection_and_wsgi_assembly_are_passive():
    runtime = ROOT / "engines/runtime_state.py"
    # The test does not import the database or either threat engine.
    assert runtime.is_file()
    for backend in ("sqlite", "postgresql"):
        rec = Recorder()
        ns = extract("engines/runtime_state.py", ["build_threat_intel_engine"], {
            "database_backend": lambda: backend,
            "PostgresThreatIntelEngine": rec.record("postgresql"),
            "_SQLiteThreatIntelEngine": rec.record("sqlite"),
        })
        ns["build_threat_intel_engine"](auto_start=False, load_default_feeds=False)
        assert rec.calls == [(backend, (), {"auto_start": False, "load_default_feeds": False})]
    for production in ("0", "1"):
        for backend in ("sqlite", "postgresql"):
            rec = Recorder()
            class Passive:
                nodes = {}
                circuits = {}
                def __getattr__(self, attr):
                    if attr.startswith("register_"):
                        return rec.record(attr)
                    return denied
            def construct(name):
                def f(*args, **kw):
                    rec.calls.append((name, args, kw))
                    return Passive()
                return f
            def gateway(**kw):
                rec.calls.append(("gateway", (), kw))
                return types.SimpleNamespace(wsgi_app=object())
            ns = extract("app.py", ["_parse_origins", "build_system", "initialize_system_wsgi"], {
                "os": fake_os({"QC_PRODUCTION": production,
                               "QC_AUTONOMY_ENABLED": "1",
                               "QC_THREAT_INTEL_AUTO_SYNC": "1"}),
                "restricted_authority": rec.record("restricted_authority"),
                "TamerianSecurityMesh": construct("mesh"),
                "build_vulnerability_engine": construct("passive_vulnerability_state"),
                "build_incident_response_orchestrator": construct("incident_state"),
                "build_auto_remediation": construct("remediation_state"),
                "build_evolution_engine": construct("evolution_state"),
                "build_threat_intel_engine": construct(backend),
                "ZeroDayPredictor": construct("predictor_state"),
                "AdvancedTelemetry": construct("telemetry_state"),
                "SecurityConfig": lambda **kw: kw,
                "_install_gateway_external_state_factories": rec.record("passive_adapter"),
                "create_security_api": gateway,
                "CorsOriginBoundaryMiddleware": lambda app, **kw: app,
                "start_autonomy_loop": denied, "logger": log(),
            })
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                apps = list(ex.map(lambda _: ns["initialize_system_wsgi"](), range(8)))
            assert all(isinstance(app, types.SimpleNamespace) for app in apps)
            authorized_params = [v[2] for v in rec.calls if v[0] == backend]
            assert authorized_params == [{"auto_start": False, "load_default_feeds": False}] * 8
            configs = [v[2] for v in rec.calls if v[0] == "gateway"]
            assert len(configs) == 8
            assert [v for v in rec.calls if v[0] == "restricted_authority"] == [("restricted_authority", (), {})] * 8
            assert all("live_scanner" not in cfg and cfg["threat_intel"] is not None for cfg in configs)


def test_ordinary_wsgi_denies_stale_restricted_authority_before_construction():
    for production in ("0", "1"):
        def held():
            raise RuntimeError("restricted PostgreSQL authority held")
        ns = extract("app.py", ["build_system"], {
            "os": fake_os({"QC_PRODUCTION": production}),
            "restricted_authority": held,
            "TamerianSecurityMesh": denied,
            "build_vulnerability_engine": denied,
            "build_incident_response_orchestrator": denied,
            "create_security_api": denied,
        })
        try:
            ns["build_system"](False, "")
        except RuntimeError as exc:
            assert str(exc) == "restricted PostgreSQL authority held"
        else:
            raise AssertionError("restricted authority hold was bypassed")


def test_gateway_unwired_optional_routes_hold_without_initializing_engines():
    path = "api/gateway.py"
    factory = item(path, "create_security_api")
    top = ast.Module(body=[n for n in factory.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))], type_ignores=[])
    forbidden = {"build_live_scanner", "LiveScanner", "ThreatIntelEngine", "QuantumKeyVault",
                 "LatticeKeyGenerator", "EntropyPool", "generate_and_store"}
    names = {n.id for n in ast.walk(top) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(top) if isinstance(n, ast.Attribute)}
    assert not forbidden & (names | attrs)
    routes = {n.name: n for n in factory.body if isinstance(n, ast.FunctionDef)}
    def route(name, data=None, scanner=None, threat=None):
        n = routes[name]
        n.decorator_list = []
        ns = {
            "live_scanner": scanner, "threat_intel": threat, "remediator": types.SimpleNamespace(generate_plan=denied),
            "jsonify": lambda data: data, "os": fake_os({"QC_REQUIRE_AUTHZ_ACK": "1"}),
            "request": types.SimpleNamespace(get_json=lambda **kw: data or {},
                args=types.SimpleNamespace(get=lambda k, default=None: default)),
        }
        exec(compile(ast.fix_missing_locations(ast.Module(body=[n], type_ignores=[])), path, "exec"), ns)
        return ns[name]
    cases = {
        "api_scanner_status": (), "api_get_scan": ("fixture",),
        "api_findings": (), "api_baselines": (), "api_remediate_finding": ("fixture",),
        "api_remediation_plan": (), "api_quantum_readiness": (),
        "api_quantum_keygen": (), "api_quantum_vault": (), "api_threat_intel_status": (),
        "api_threat_intel_feeds": (),
    }
    for name, args in cases.items():
        r = route(name)(*args)
        assert r[1] == 503 and isinstance(r[0]["error"], str), name
    assert route("api_live_scan", {"target": "fixture"})()[0]["error"] == "authorization_ack_required"
    assert route("api_live_scan", {"target": "fixture", "acknowledge_authorized": True})()[1] == 503
    scanner = types.SimpleNamespace(get_status=lambda: {"fixture": "held"}, scan=denied)
    threat = types.SimpleNamespace(get_stats=lambda: {"scheduler": {"running": False}}, sync_due_feeds=denied)
    # Error-redaction contract retains the same harmless in-memory invocation.
    for error, expected in ((PermissionError, 403), (RuntimeError, 500)):
        def fail(*args, **kwargs):
            raise error("private-fixture-marker")
        fake = types.SimpleNamespace(scan=fail)
        response = route("api_live_scan", {"target": "fixture", "acknowledge_authorized": True}, scanner=fake)()
        assert response[1] == expected and "private-fixture-marker" not in str(response)
    assert route("api_scanner_status", scanner=scanner)() == {"fixture": "held"}
    assert route("api_threat_intel_status", threat=threat)() == {"scheduler": {"running": False}}
    # No route authentication/authorization decorators were changed.
    current = (ROOT / path).read_text(encoding="utf-8")
    assert '@require_permission("admin")\n    def api_quantum_keygen' in current
    assert '@require_permission("execute")\n    def api_live_scan' in current


def test_existing_gateway_fixture_supplies_in_memory_scanner():
    # Execute the actual fixture with no pytest/product imports and harmless
    # spies. This preserves existing scanner-route test behavior after
    # retiring eager construction, without any real scanner invocation.
    path = "tests/conftest.py"
    calls = Recorder()
    class Dummy:
        pass

    n = next(x for x in tree(path).body if isinstance(x, ast.ClassDef) and x.name == "DummyLiveScanner")
    ns = {}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[n], type_ignores=[])), path, "exec"), ns)
    dummy_scanner = ns["DummyLiveScanner"]

    def gateway(*args, **kw):
        assert type(kw["live_scanner"]) is dummy_scanner
        assert kw["live_scanner"].get_status()["storage_backend"] == "memory-test-double"
        calls.calls.append(("gateway", args, kw))
        return types.SimpleNamespace(testing=False)

    mp = types.SimpleNamespace(setenv=lambda *a, **k: None, delenv=lambda *a, **k: None, setattr=denied)
    env = extract(path, ["app_factory"], {
        "os": fake_os({}), "SecurityConfig": lambda **kw: kw,
        "create_security_api": gateway, "DummyMesh": Dummy, "DummyVuln": Dummy,
        "DummyIR": Dummy, "DummyLiveScanner": dummy_scanner,
        "_make_keys_json": lambda *a: "inert-fixture",
    })
    make = env["app_factory"](Path("never-used-for-io"), mp)
    for prod in (False, True):
        for auth in (False, True):
            result = make(require_api_key=auth, production=prod)
            assert result.testing
    assert len(calls.calls) == 4


if __name__ == "__main__":
    for name, fn in sorted(globals().copy().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(name, "PASS")
    print("STARTUP_BOUNDARY_PASS; NO_PRODUCT_IMPORTS_OR_NETWORK")
