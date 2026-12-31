"""Pre-runtime containment attestation. Synthetic sockets only; no QC imports."""
import errno, json, os, pathlib, socket, tempfile
def require(ok, reason):
    if not ok:
        raise SystemExit("NATIVE_ISOLATION_DENIED: " + reason)
require(os.getuid() != 0, "runtime user is root")
interfaces = {name for _, name in socket.if_nameindex()}
require(interfaces == {"lo"}, "unexpected network interfaces")
status = {}
for line in pathlib.Path("/proc/self/status").read_text().splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        status[k] = v.strip()
require(int(status.get("CapEff", "1"), 16) == 0, "effective capabilities are present")
require(status.get("NoNewPrivs") == "1", "new privileges are not disabled")
require(not pathlib.Path("/var/run/docker.sock").exists(), "host Docker socket visible")
require(not any(k.startswith(("QC_", "AWS_", "AZURE_", "GITHUB_", "OPENAI_", "DATABASE_URL")) for k in os.environ),
        "unexpected runtime authority environment")
try:
    pathlib.Path("/qc-native-canary-root-probe").write_text("must not write")
except OSError as exc:
    require(exc.errno in {errno.EROFS, errno.EACCES, errno.EPERM}, "unexpected root-write outcome")
else:
    raise SystemExit("NATIVE_ISOLATION_DENIED: root filesystem writable")
with tempfile.TemporaryDirectory() as d:
    p = pathlib.Path(d, "fixture")
    p.write_bytes(b"native-canary")
    require(p.read_bytes() == b"native-canary", "ephemeral scratch unavailable")
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(2)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
        cli.settimeout(2)
        cli.connect(srv.getsockname())
        conn, peer = srv.accept()
        with conn:
            require(peer[0] == "127.0.0.1", "unexpected loopback peer")
            cli.sendall(b"synthetic-fixture")
            require(conn.recv(64) == b"synthetic-fixture", "synthetic loopback roundtrip failed")
# Documentation-range destination only; no public network target or DNS query.
egress = []
for family, addr, typ in [(socket.AF_INET, ("192.0.2.1", 9), socket.SOCK_STREAM),
                          (socket.AF_INET, ("192.0.2.1", 53), socket.SOCK_DGRAM)]:
    with socket.socket(family, typ) as s:
        s.settimeout(0.5)
        try:
            s.connect(addr)
        except OSError as exc:
            require(exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM},
                    "egress result not a deterministic denial")
            egress.append(exc.errno)
        else:
            raise SystemExit("NATIVE_ISOLATION_DENIED: external route exists")
print("NATIVE_ISOLATION_CANARY=PASS " + json.dumps({
    "interfaces": sorted(interfaces), "uid": os.getuid(), "cap_eff": status["CapEff"],
    "no_new_privs": status["NoNewPrivs"], "loopback_roundtrip": True,
    "testnet_tcp_udp_denials": egress, "root_readonly": True, "temporary_file": True,
    "docker_socket_absent": True, "runtime_authority_env_absent": True,
}, sort_keys=True))
