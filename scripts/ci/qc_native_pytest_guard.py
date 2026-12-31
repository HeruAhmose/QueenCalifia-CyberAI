"""Runtime test guard; independent Docker network-none containment is required first."""
import ipaddress, os, pathlib, socket, sys, threading, traceback
import pytest
DENIED = []
LOCK = threading.Lock()
SCANNER_PORTS = set()
ROOT = pathlib.Path.cwd().resolve()
_original_connect = socket.socket.connect
_original_connect_ex = socket.socket.connect_ex
_original_sendto = socket.socket.sendto
_original_getaddrinfo = socket.getaddrinfo
_original_gethostbyname = socket.gethostbyname
_original_gethostbyname_ex = socket.gethostbyname_ex
_original_gethostbyaddr = socket.gethostbyaddr
def deny(kind):
    # Record operation class and exact source call site, not credentials or raw data.
    stack = traceback.extract_stack(limit=8)
    with LOCK:
        DENIED.append((kind, [(pathlib.Path(x.filename).name, x.lineno, x.name) for x in stack[:-1]]))
    raise PermissionError("QC_NATIVE_TEST_GUARD_DENIED: " + kind)
def loopback(host):
    if host is None or host == "" or host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except (TypeError, ValueError):
        return False
def endpoint(address):
    if isinstance(address, tuple):
        if not loopback(address[0]):
            deny("non-loopback-connect")
        if os.environ.get("QC_NATIVE_SCOPE") == "scanner" and address[1] not in SCANNER_PORTS:
            deny("scanner-port-outside-owned-fixture")
    elif isinstance(address, str):
        if not address.startswith("/tmp/") and not address.startswith("\x00"):
            deny("non-fixture-unix-socket")
def guarded_connect(s, address):
    endpoint(address); return _original_connect(s, address)
def guarded_connect_ex(s, address):
    endpoint(address); return _original_connect_ex(s, address)
def guarded_sendto(s, data, *args):
    if args:
        endpoint(args[-1])
    return _original_sendto(s, data, *args)
def guarded_getaddrinfo(host,*a,**k):
    if not loopback(host):
        deny("non-loopback-name-resolution")
    return _original_getaddrinfo(host,*a,**k)
def guarded_gethostbyname(host):
    if not loopback(host):deny("non-loopback-name-resolution")
    return "127.0.0.1" if host=="localhost" else host
def guarded_gethostbyname_ex(host):
    if not loopback(host):deny("non-loopback-name-resolution")
    return (host,[],[guarded_gethostbyname(host)])
def guarded_gethostbyaddr(host):
    if not loopback(host):deny("non-loopback-reverse-resolution")
    return (host,[],[host])
def audit(event,args):
    if event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.spawn"):
        for frame in traceback.extract_stack(limit=24):
            if pathlib.Path(frame.filename).name in ("auto_remediation.py","incident_response.py","live_scanner.py","tasks.py"):
                deny("product-command-execution")
def pytest_configure(config):
    socket.socket.connect=guarded_connect
    socket.socket.connect_ex=guarded_connect_ex
    socket.socket.sendto=guarded_sendto
    socket.getaddrinfo=guarded_getaddrinfo
    socket.gethostbyname=guarded_gethostbyname
    socket.gethostbyname_ex=guarded_gethostbyname_ex
    socket.gethostbyaddr=guarded_gethostbyaddr
    sys.addaudithook(audit)
    # Actual remediation commands and real queue dispatch are outside qualification.
    # Registered task functions are not started. Test doubles remain test doubles.
    import celery
    def no_dispatch(*a,**k):deny("actual-task-dispatch")
    celery.Celery.send_task=no_dispatch
    celery.Task.apply_async=no_dispatch
    print("QC_NATIVE_TEST_GUARD_ARMED")
@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    if os.environ.get("QC_NATIVE_SCOPE") == "scanner":
        global SCANNER_PORTS
        SCANNER_PORTS = set()
        fixtures = getattr(item, "funcargs", {})
        if fixtures.get("http_server") is not None:
            SCANNER_PORTS.add(fixtures["http_server"].server_port)
        if fixtures.get("closed_port") is not None:
            SCANNER_PORTS.add(fixtures["closed_port"])
        try:
            yield
        finally:
            SCANNER_PORTS = set()
    else:
        yield

def pytest_sessionfinish(session, exitstatus):
    if DENIED:
        for k,s in DENIED:print("QC_NATIVE_TEST_GUARD_DENIAL",k,s)
        session.exitstatus=pytest.ExitCode.TESTS_FAILED
    else:
        print("QC_NATIVE_TEST_GUARD_DENIED_COUNT=0")
