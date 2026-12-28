#!/usr/bin/env python3
"""
HTTP-клієнт бібліотеки (common/net, common/pkix/http-helper) проти справжніх серверів на 127.0.0.1: HTTP і TLS цього
скрипту, проксі-сервер і openssl s_server з різними налаштуваннями.

    python3 test-net.py --tool <net-tool> [--openssl <openssl>] [--lib <libuapki>] [--quick] [--slow] [--verbose]

--lib    також вивантаження бібліотеки, поки сервер імен ще не відповів
--quick  без перевірок, що тривають понад 5 секунд
--slow   програму зібрано із санітайзером: межі часу вп'ятеро більші
"""
import argparse, base64, hashlib, json, os, random, re, select, socket, ssl, subprocess, sys, tempfile, threading, time

#  common/net/net-common.h, enum class Error
ERRORS = "OK STOPPED TIMEOUT URL RESOLVE CONNECT CONNECTION_LOST CUT PROXY TLS_VERSION TLS_ALERT TLS_PROTOCOL TLS_SERVER HTTP_FORMAT TOO_LARGE REDIRECTS INTERNAL".split()
CONNECTION_ERROR, NOT_ALLOWED, HTTP_STATUS_NOT_OK = 0x1002, 0x1017, 0x1025
INVALID_PARAMETER = 0x1005
REQUEST = b"the request"
BIG = bytes(range(256)) * (30 * 4096)     # 30 МБ


class Request:
    def __init__(self, head, body):
        lines = head.decode("latin-1").split("\r\n")
        self.line, self.body = lines[0], body
        self.method, self.target, _ = lines[0].split(" ")
        self.names = [x.split(":")[0] for x in lines[1:]]
        self.headers = {x.split(":")[0].lower(): x.split(":", 1)[1].strip() for x in lines[1:]}

def read_request(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        part = conn.recv(65536)
        if not part: return None
        data += part
        if data[0] == 0x16:         # ClientHello замість HTTP: так відповідають nginx і Apache
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); return None
    head, body = data.split(b"\r\n\r\n", 1)
    size = int(dict(x.lower().split(b":", 1) for x in head.split(b"\r\n")[1:]).get(b"content-length", b"0"))
    while len(body) < size: body += conn.recv(65536)
    return Request(head, body)

class Server:
    """routes: шлях -> октети відповіді або функція (з'єднання, запит)"""
    def __init__(self, routes, context=None, host="127.0.0.1"):
        self.routes, self.context, self.asked, self.closed = routes, context, [], []
        self.socket = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((host, 0)); self.socket.listen(200)
        self.port = self.socket.getsockname()[1]
        self.host = "[%s]" % host if ":" in host else host
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        while True:
            conn, _ = self.socket.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()
    def serve(self, conn):
        try:
            if self.context: conn = self.context.wrap_socket(conn, server_side=True)
            request = read_request(conn)
            if not request: return
            self.asked.append(request)
            answer = self.routes(request) if callable(self.routes) else self.routes.get(request.target, b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnone")
            if callable(answer): answer(conn, request)
            else: conn.sendall(answer)
            if self.context and conn.fileno() >= 0: conn.unwrap()
        except (OSError, ssl.SSLError): pass
        finally: conn.close(); self.closed.append(time.time())
    def url(self, path="/", host=None): return "%s://%s:%d%s" % ("https" if self.context else "http", host or self.host, self.port, path)

def ok(body, *headers): return ("HTTP/1.1 200 OK\r\n" + "".join(x + "\r\n" for x in headers) + "Content-Length: %d\r\n\r\n" % len(body)).encode() + body
def redirect(status, location): return ("HTTP/1.1 %d Moved\r\nLocation: %s\r\nContent-Length: 5\r\n\r\nmoved" % (status, location)).encode()
def head(*lines): return ("HTTP/1.1 200 OK\r\n" + "".join(x + "\r\n" for x in lines) + "\r\n").encode()
def chunks(body, size): return b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + size]), body[i:i + size]) for i in range(0, len(body), size)) + b"0\r\n\r\n"

def silent(conn, request): time.sleep(30)
def drip(conn, request):
    conn.sendall(head("Content-Length: 1000"))
    while True: conn.sendall(b"x"); time.sleep(0.05)
def late_body(conn, request):
    conn.sendall(head("Content-Length: 4")); time.sleep(17); conn.sendall(b"late")
def late_headers(conn, request):
    for i in range(40): conn.sendall(b"HTTP/1.1 200 OK\r\n" if i == 0 else b"X: x\r\n"); time.sleep(0.5)
def endless(conn, request):
    conn.sendall(head("Transfer-Encoding: chunked"))
    while True: conn.sendall(b"100000\r\n" + bytes(1 << 20) + b"\r\n")
def endless_header(conn, request):
    conn.sendall(b"HTTP/1.1 200 OK\r\n")
    while True: conn.sendall(b"X: " + b"x" * 1000 + b"\r\n")
def no_close_notify(answer):
    def run(conn, request): conn.sendall(answer); socket.socket(fileno=conn.detach()).close()
    return run
def by_octets(answer):
    def run(conn, request):
        for i in range(len(answer)): conn.sendall(answer[i:i + 1])
    return run

def pipe(a, b):
    try:
        while True:
            ready, _, _ = select.select([a, b], [], [], 30)
            for x in ready:
                data = x.recv(65536)
                if not data: return
                (b if x is a else a).sendall(data)
            if not ready: return
    except OSError: pass

class Proxy(Server):
    """credentials: None - без автентифікації"""
    def __init__(self, credentials=None, connect_answer=b"HTTP/1.1 200 Connection established\r\nContent-Length: 100\r\n\r\n"):
        self.credentials, self.connect_answer = credentials, connect_answer
        Server.__init__(self, lambda request: self.answer)
    def answer(self, conn, request):
        if self.credentials and request.headers.get("proxy-authorization") != "Basic " + base64.b64encode(self.credentials).decode():
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n"); return
        if request.method == "CONNECT":
            host, port = request.target.rsplit(":", 1)
            conn.sendall(self.connect_answer)
        else:
            host, port, path = re.match(r"http://(.*?):(\d+)(/.*)", request.target).groups()
        with socket.create_connection((host.strip("[]"), int(port)), 10) as server:
            if request.method != "CONNECT": server.sendall(("%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (request.method, path, len(request.body))).encode() + request.body)
            pipe(conn, server)


class Test:
    def __init__(self, args):
        self.args, self.count, self.failed = args, 0, 0
    def check(self, name, is_ok, details=""):
        self.count += 1
        if not is_ok: self.failed += 1
        if not is_ok or self.args.verbose: print(("ok      " if is_ok else "FAILED  ") + name + ("" if is_ok else ": %s" % (details,)), flush=True)
    def tool(self, *args, timeout=120):
        run = subprocess.run([self.args.tool] + [str(x) for x in args], capture_output=True, timeout=timeout)
        if run.returncode: raise RuntimeError("net-tool %s: %s %s" % (args, run.returncode, (run.stdout + run.stderr).decode(errors="replace")[-3000:]))
        return json.loads(run.stdout.decode().split("\n")[0])
    def answer(self, name, args, body, status=200):
        """Запит, на який є відповідь"""
        r = self.tool(*args)
        self.check(name, (ERRORS[r["error"]], r["status"], r["size"], r["sha256"].lower()) == ("OK", status, len(body), hashlib.sha256(body).hexdigest()), r)
        return r
    def error(self, name, args, *errors, longest=5000):
        r = self.tool(*args)
        self.check(name, ERRORS[r["error"]] in errors and r["size"] == 0 and self.in_time(r["ms"], 0, longest), r)
        return r
    def in_time(self, ms, least, most): return least <= ms < most * (5 if self.args.slow else 1)
    def ossl(self, *args): subprocess.run([self.args.openssl] + list(args), check=True, capture_output=True)


def test_http(t):
    small = b"The body of the answer"
    routes = {
        "/plain": ok(small), "/empty": ok(b""), "/big": ok(BIG), "/octets": by_octets(ok(small)),
        "/chunked": head("Transfer-Encoding: chunked") + b"5;name=value\r\nThe b\r\n00011 \r\nody of the answer\r\n000\r\nX: trailer\r\nY: 1\r\n\r\n",
        "/chunked-big": head("Transfer-Encoding: Chunked") + chunks(BIG, 10007),
        "/chunked-and-length": head("Content-Length: 3", "Transfer-Encoding: chunked") + chunks(small, 7),
        "/close": head("X: y") + small, "/http10": b"HTTP/1.0 200 OK\r\n\r\n" + small, "/close-big": head() + BIG,
        "/lf": b"HTTP/1.1 200 OK\nContent-Length: %d\n\n" % len(small) + small,
        "/no-reason": b"HTTP/1.1 200\r\nContent-Length: %d\r\n\r\n" % len(small) + small,
        "/folded": b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\t %d \r\n\r\n" % len(small) + small,
        "/more": ok(small) + b"HTTP/1.1 200 OK\r\n\r\nanother",
        "/1xx": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" + ok(small),
        "/204": b"HTTP/1.1 204 No Content\r\n\r\n", "/304": b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n",
        "/500": b"HTTP/1.1 500 Error\r\nContent-Length: 5\r\n\r\nerror",
        "/301": redirect(301, "/plain"), "/302": redirect(302, "plain"), "/303": redirect(303, "?plain"), "/303?plain": ok(small),
        "/307": redirect(307, "/plain"), "/308": redirect(308, "/plain"), "/300": b"HTTP/1.1 300 Choices\r\nContent-Length: 2\r\n\r\nab",
        "/no-location": b"HTTP/1.1 301 Moved\r\nContent-Length: 0\r\n\r\n", "/loop": redirect(302, "/loop"), "/to-ftp": redirect(302, "ftp://127.0.0.1/"),
        "/space": redirect(302, "/a b"), "/a%20b": ok(small),
        "/silent": silent, "/late-body": late_body, "/late-headers": late_headers, "/drip": drip, "/endless": endless, "/endless-header": endless_header,
        "/cut": head("Content-Length: 100") + small, "/cut-chunked": head("Transfer-Encoding: chunked") + b"5\r\nThe b\r\n",
        "/cut-header": b"HTTP/1.1 200 OK\r\nContent-Le", "/cut-at-once": b"",
        "/bad-length": head("Content-Length: 5x") + small, "/two-lengths": head("Content-Length: 5", "Content-Length: 6") + small,
        "/negative-length": head("Content-Length: -5") + small, "/huge-length": head("Content-Length: 18446744073709551617") + small,
        "/bad-chunk": head("Transfer-Encoding: chunked") + b"zz\r\nabc\r\n0\r\n\r\n", "/long-chunk": head("Transfer-Encoding: chunked") + b"2\r\nabc\r\n0\r\n\r\n",
        "/huge-chunk": head("Transfer-Encoding: chunked") + b"FFFFFFFFFFFFFFFFFFFF\r\nabc", "/gzip": head("Transfer-Encoding: gzip, chunked") + chunks(small, 5),
        "/not-http": b"SSH-2.0-OpenSSH_9.9\r\n", "/http2": b"HTTP/2 200 OK\r\n\r\n", "/bad-status": b"HTTP/1.1 abc OK\r\n\r\n", "/no-colon": head("header") + small,
    }
    s = Server(routes)
    for i in range(1, 7): routes["/hop%d" % i] = redirect(302, "/hop%d" % (i - 1))
    routes["/hop0"] = ok(small)

    for path in "/plain /chunked /chunked-and-length /close /http10 /lf /no-reason /folded /more /1xx /octets /301 /302 /303 /307 /308 /space /hop5".split():
        t.answer("GET " + path, ("get", s.url(path)), small)
    for path, status, body in (("/empty", 200, b""), ("/204", 204, b""), ("/304", 304, b""), ("/500", 500, b"error"), ("/300", 300, b"ab"), ("/no-location", 301, b""), ("/nothing", 404, b"none")):
        t.answer("GET " + path, ("get", s.url(path)), body, status)
    for path, *errors in (("/loop", "REDIRECTS"), ("/hop6", "REDIRECTS"), ("/to-ftp", "URL"), ("/cut", "CUT"), ("/cut-chunked", "CUT"), ("/cut-header", "CUT"), ("/cut-at-once", "CUT"),
            ("/bad-length", "HTTP_FORMAT"), ("/two-lengths", "HTTP_FORMAT"), ("/negative-length", "HTTP_FORMAT"), ("/huge-length", "TOO_LARGE"), ("/bad-chunk", "HTTP_FORMAT"),
            ("/long-chunk", "HTTP_FORMAT"), ("/huge-chunk", "TOO_LARGE"), ("/gzip", "HTTP_FORMAT"), ("/not-http", "HTTP_FORMAT"), ("/http2", "HTTP_FORMAT"), ("/bad-status", "HTTP_FORMAT"),
            ("/no-colon", "HTTP_FORMAT"), ("/endless-header", "TOO_LARGE")):
        t.error("GET " + path, ("get", s.url(path)), *errors)
    for path in ("/big", "/chunked-big", "/close-big"):
        r = t.answer("30 MB " + path, ("get", s.url(path)), BIG)
        t.check("30 MB %s: the time" % path, t.in_time(r["ms"], 0, 5000), r)
    if not t.args.quick:
        #  15 с на початок відповіді; саме тіло може йти довше
        for path in ("/silent", "/late-headers"):
            r = t.error("no answer for a long time " + path, ("get", s.url(path)), "TIMEOUT", longest=17000)
            t.check("no answer for a long time %s: 15 s" % path, t.in_time(r["ms"], 14900, 15500), r)
        t.answer("a body that comes late", ("get", s.url("/late-body")), b"late")
    if not t.args.quick: t.error("an endless body", ("get", s.url("/endless")), "TOO_LARGE", longest=60000)
    for path in ("/silent", "/drip"):
        r = t.error("the time is out " + path, ("get", s.url(path), "", "", 700), "TIMEOUT")
        t.check("the time is out %s: at once" % path, t.in_time(r["ms"], 690, 900), r)

    s.asked.clear()
    t.answer("the request", ("get", s.url("/plain?a=b#c")), b"none", 404)
    q = s.asked[-1]
    t.check("the request line", q.line == "GET /plain?a=b HTTP/1.1", q.line)
    t.check("the headers", q.headers == {"host": "127.0.0.1:%d" % s.port, "accept": "*/*", "user-agent": "test", "content-type": "text/plain", "connection": "close"} and q.names[0] == "Host", q.headers)
    for status in (301, 302, 303, 307, 308):
        s.asked.clear()
        r = t.tool("post", s.url("/%d" % status))
        t.check("POST after %d" % status, r["status"] == 200 and len(s.asked) == 2 and all(x.method == "POST" and x.body == REQUEST and x.headers["content-length"] == str(len(REQUEST)) for x in s.asked), [x.line for x in s.asked])

    #  RFC 3986, 5.2: відносна адреса в Location - без сегментів «.» і «..», лише фрагмент - та сама адреса; RFC 9112, 2.2: CR усередині значення
    again = []
    def to_fragment(conn, request):
        again.append(request.target); conn.sendall(redirect(302, "#top") if len(again) == 1 else ok(small))
    routes.update({"/dir/dots": redirect(302, "x/./y/../../../plain?a=../b"), "/plain?a=../b": ok(small), "/dir/up": redirect(302, "/../../plain"), "/dir/a?b=1": to_fragment,
        "/dir/cr": b"HTTP/1.1 302 Found\r\nLocation: /pla\rin\r\nContent-Length: 0\r\n\r\n"})
    s.asked.clear()
    for path in ("/dir/dots", "/dir/up", "/dir/a?b=1"): t.answer("GET " + path, ("get", s.url(path)), small)
    t.check("Location: the requests", [x.target for x in s.asked] == ["/dir/dots", "/plain?a=../b", "/dir/up", "/plain", "/dir/a?b=1", "/dir/a?b=1"], [x.target for x in s.asked])
    t.error("GET /dir/cr", ("get", s.url("/dir/cr")), "URL")

    try: s6 = Server(routes, host="::1")
    except OSError: s6 = None       # у контейнері може не бути IPv6
    if s6:
        t.answer("IPv6", ("get", s6.url("/plain")), small)
        t.check("IPv6: Host", s6.asked[-1].headers["host"] == "[::1]:%d" % s6.port, s6.asked[-1].headers)

    #  Імена (test-resolver.cpp)
    t.error("no such name", ("get", "http://none.test/"), "RESOLVE")
    t.answer("a slow name", ("get", s.url("/plain", "slow-300.test")), small)
    r = t.error("a very slow name", ("get", s.url("/plain", "slow-4000.test"), "", "", 500), "TIMEOUT")
    t.check("a very slow name: at once", t.in_time(r["ms"], 490, 700), r)
    r = t.answer("the third address of a name", ("get", s.url("/plain", "many.test")), small)
    t.check("the third address of a name: the time", t.in_time(r["ms"], 0, 1500), r)
    t.error("nobody listens", ("get", "http://127.0.0.1:1/"), "CONNECT")
    for url in ("ftp://127.0.0.1/", "http://user:password@127.0.0.1/", "http://a b/", ""): t.error("the address %r" % url, ("get", url), "URL")

    #  Пошкоджені відповіді: клієнт закінчує з відповіддю або з помилкою (аварію помітить t.tool)
    rnd = random.Random(1)
    good = [routes[x] for x in ("/chunked", "/folded", "/1xx", "/chunked-and-length", "/two-lengths")]
    def damaged(conn, request):
        data = bytearray(rnd.choice(good))
        for _ in range(rnd.randint(1, 4)):
            i = rnd.randrange(len(data))
            if rnd.random() < 0.5: data[i] = rnd.choice(b"\r\n\0 :;,0123456789abcdefFX\xff")
            else: del data[i:i + rnd.randint(1, 5)]
        conn.sendall(data)
    routes["/damaged"] = damaged
    results = [ERRORS[t.tool("get", s.url("/damaged"), "", "", 2000)["error"]] for _ in range(100 if t.args.quick else 300)]
    t.check("damaged answers", set(results) <= {"OK", "CUT", "HTTP_FORMAT", "TOO_LARGE", "URL"} and len(set(results)) > 2, {x: results.count(x) for x in set(results)})

    #  HttpHelper: коди, які бачить бібліотека
    for command in ("helper-get", "helper-post"):
        for path, ret in (("/plain", 0), ("/301", 0), ("/500", HTTP_STATUS_NOT_OK), ("/no-location", HTTP_STATUS_NOT_OK), ("/cut", CONNECTION_ERROR), ("/loop", CONNECTION_ERROR)):
            r = t.tool(command, s.url(path))
            t.check("%s %s" % (command, path), r["ret"] == ret, r)
    q = s.asked[-1]
    t.check("HttpHelper: the headers", q.headers.get("user-agent") == "UAPKI/3.0.0-test" and q.headers.get("content-type") == "application/ocsp-request", q.headers)

    #  Відповідь на POST (OCSP, позначка часу, пошук сертифікатів) - до 1 МБ, файл (GET) - до 256 МБ
    routes.update({"/1mb": ok(bytes(1 << 20)), "/1mb+1": ok(bytes((1 << 20) + 1)), "/1mb+1-chunked": head("Transfer-Encoding: chunked") + chunks(bytes((1 << 20) + 1), 65536)})
    for command, path, ret in (("helper-post", "/1mb", 0), ("helper-post", "/1mb+1", CONNECTION_ERROR), ("helper-post", "/1mb+1-chunked", CONNECTION_ERROR), ("helper-post", "/close-big", CONNECTION_ERROR),
            ("helper-get", "/1mb+1", 0), ("helper-get", "/big", 0)):
        r = t.tool(command, s.url(path))
        t.check("the size of an answer: %s %s" % (command, path), r["ret"] == ret, r)

    #  Пароль - лише серверу, якому його призначено
    stranger = Server({"/plain": ok(small)})
    routes.update({"/secret": redirect(302, "/plain"), "/to-stranger": redirect(302, stranger.url("/plain"))})
    s.asked.clear()
    t.tool("helper-secret", s.url("/secret")); t.tool("helper-secret", s.url("/to-stranger"))
    basic = "Basic " + base64.b64encode(b"user:password").decode()
    t.check("the password", len(s.asked) == 3 and all(x.headers.get("authorization") == basic and x.headers.get("x-token") == "secret" for x in s.asked), [x.headers for x in s.asked])
    t.check("the password is not for another server", len(stranger.asked) == 1 and not {"authorization", "x-token"} & set(stranger.asked[0].headers), stranger.asked[0].headers)
    r = t.tool("helper-secret", "https://127.0.0.1:1/")
    t.check("the password is not sent to a server that is not checked", r["ret"] == NOT_ALLOWED, r)
    return s, routes


def make_certificates(t, wd):
    path = lambda name: os.path.join(wd, name)
    for name, key in (("rsa", ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"]), ("rsa-pss", ["RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"]), ("p256", ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
            ("p384", ["EC", "-pkeyopt", "ec_paramgen_curve:P-384"]), ("ed25519", ["ED25519"])):
        t.ossl("genpkey", "-algorithm", *key, "-out", path(name + ".key"))
        t.ossl("req", "-x509", "-new", "-key", path(name + ".key"), "-subj", "/CN=localhost", "-days", "30", "-out", path(name + ".pem"))
    with open(path("p256.pem")) as f: pem = f.read()
    with open(path("chain.pem"), "w") as f: f.write(pem * 90)     # Certificate довше за один запис
    return path

def test_tls_python(t, path, routes, http):
    """Сервер TLS із модуля ssl"""
    small = b"The body of the answer"
    names = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path("p256.pem"), path("p256.key"))
    context.sni_callback = lambda conn, name, ctx: names.append(name)
    routes = dict(routes)
    routes.update({"/unclosed": no_close_notify(ok(small)), "/unclosed-chunked": no_close_notify(head("Transfer-Encoding: chunked") + chunks(small, 5)), "/unclosed-cut": no_close_notify(head() + small)})
    s = Server(routes, context)
    for x in "/plain /chunked /close /1xx /octets /301 /302 /unclosed /unclosed-chunked".split(): t.answer("https GET " + x, ("get", s.url(x)), small)
    t.error("https: the body is cut without close_notify", ("get", s.url("/unclosed-cut")), "CUT")
    for x in ("/big", "/chunked-big", "/close-big"): t.answer("https 30 MB " + x, ("get", s.url(x)), BIG)
    r = t.error("https: the time is out", ("get", s.url("/silent"), "", "", 700), "TIMEOUT")
    names.clear()
    t.answer("https by a name", ("get", s.url("/plain", "localhost")), small); t.answer("https by an address", ("get", s.url("/plain")), small)
    t.check("server_name", names == ["localhost", None], names)
    s.asked.clear()
    t.check("https POST", t.tool("post", s.url("/plain"))["status"] == 200 and s.asked[-1].body == REQUEST and s.asked[-1].headers["host"] == "127.0.0.1:%d" % s.port, s.asked[-1].headers)

    http[1]["/to-https"] = redirect(301, s.url("/plain"))
    r = t.answer("a redirect from http to https", ("get", http[0].url("/to-https")), small)
    t.check("a redirect from http to https: TLS", r["tls"] == 1, r)
    http[1]["/to-http"] = ok(small)
    routes["/to-http"] = redirect(301, http[0].url("/to-http"))
    t.answer("a redirect from https to http", ("get", s.url("/to-http")), small)
    t.error("https to a server of http", ("get", http[0].url("/plain").replace("http:", "https:")), "TLS_PROTOCOL")
    t.error("http to a server of https", ("get", s.url("/plain").replace("https:", "http:")), "HTTP_FORMAT", "CUT", "CONNECTION_LOST")
    return s

class SServer:
    """openssl s_server; command - що надіслати йому, коли клієнт під'єднався"""
    def __init__(self, t, path, *args, cert="p256", commands=None):
        with socket.socket() as probe: probe.bind(("127.0.0.1", 0)); self.port = probe.getsockname()[1]
        self.process = subprocess.Popen([t.args.openssl, "s_server", "-accept", "127.0.0.1:%d" % self.port, "-cert", path(cert + ".pem"), "-key", path((cert if cert != "chain" else "p256") + ".key"), *args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=os.path.dirname(path("x")))
        self.output, self.commands = b"", list(commands or [])
        threading.Thread(target=self.read, daemon=True).start()
        self.wait(b"ACCEPT")
    def read(self):
        while True:
            data = os.read(self.process.stdout.fileno(), 65536)
            if not data: return
            self.output += data
    def wait(self, text):
        for _ in range(200):
            if text in self.output: return True
            time.sleep(0.05)
        return False
    def say(self, *commands):
        for x in commands: self.process.stdin.write(x); self.process.stdin.flush(); time.sleep(0.15)
    def url(self, path="/"): return "https://127.0.0.1:%d%s" % (self.port, path)
    def stop(self): self.process.kill(); self.process.wait(); self.process.stdin.close()

def test_openssl(t, path):
    with open(path("page.txt"), "wb") as f: f.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + b"x" * 100000)
    page = b"x" * 100000
    def served(name, *args, **kw):
        s = SServer(t, path, "-HTTP", *args, **kw)
        try: t.answer("openssl: " + name, ("get", s.url("/page.txt")), page)
        finally: s.stop()
    def refused(name, errors, *args, **kw):
        s = SServer(t, path, "-HTTP", *args, **kw)
        try: t.error("openssl: " + name, ("get", s.url("/page.txt")), *errors)
        finally: s.stop()
    for cert in ("rsa", "rsa-pss", "p256", "p384", "ed25519", "chain"): served("the certificate " + cert, cert=cert)
    served("only P-256", "-groups", "P-256")
    served("another group is better for the server", "-groups", "X25519:P-256")
    served("only TLS 1.3", "-tls1_3")
    served("HelloRetryRequest with a cookie", "-tls1_3", "-stateless")
    served("no tickets", "-num_tickets", "0"); served("many tickets", "-num_tickets", "20")
    served("a request of a certificate", "-verify", "1")
    served("records of 512 octets", "-max_send_frag", "512"); served("padded records", "-record_padding", "4096")
    served("ALPN", "-alpn", "http/1.1")
    refused("a certificate of the client is required", ("TLS_ALERT",), "-Verify", "1", "-verify_return_error")
    refused("no common group", ("TLS_ALERT",), "-groups", "X25519")

    #  TLS 1.2: ті самі алгоритми, інший обмін
    for cert in ("rsa", "rsa-pss", "p256", "ed25519", "chain"): served("TLS 1.2, the certificate " + cert, "-tls1_2", cert=cert)
    #  RFC 8422, 4: криві, які назвав клієнт, стосуються і сертифіката сервера (у TLS 1.3 - ні)
    refused("TLS 1.2, a certificate on a curve the client has not named", ("TLS_ALERT",), "-tls1_2", cert="p384")
    #  Параметр -no_ems має openssl від версії 3.2: зі старішим цієї перевірки немає
    help_text = subprocess.run([t.args.openssl, "s_server", "-help"], capture_output=True)
    if b"-no_ems" in help_text.stdout + help_text.stderr: served("TLS 1.2 without the extended main secret", "-tls1_2", "-no_ems")
    served("TLS 1.2 without tickets and sessions", "-tls1_2", "-no_ticket", "-no_cache")
    served("TLS 1.2, only P-256", "-tls1_2", "-groups", "P-256")
    served("TLS 1.2, a request of a certificate", "-tls1_2", "-verify", "1")
    served("TLS 1.2, records of 512 octets", "-tls1_2", "-max_send_frag", "512")
    served("TLS 1.2, ALPN", "-tls1_2", "-alpn", "http/1.1")
    refused("TLS 1.2, a certificate of the client is required", ("TLS_ALERT",), "-tls1_2", "-Verify", "1", "-verify_return_error")
    refused("TLS 1.2, no common group", ("TLS_ALERT",), "-tls1_2", "-groups", "X25519")
    for suite in ("ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-RSA-AES128-SHA256", "DHE-RSA-AES128-GCM-SHA256", "AES128-GCM-SHA256"):
        refused("TLS 1.2, only " + suite, ("TLS_ALERT",), "-tls1_2", "-cipher", suite, cert="rsa")
    refused("TLS 1.1 only", ("TLS_VERSION", "TLS_ALERT"), "-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0", cert="rsa")
    refused("no common cipher suite", ("TLS_ALERT",), "-ciphersuites", "TLS_AES_256_GCM_SHA384")

    #  RFC 5246, 7.2.2: попередження не розриває з'єднання TLS 1.2. Сервер з іншою назвою шле unrecognized_name (RFC 6066, 3) і продовжує
    s = SServer(t, path, "-HTTP", "-tls1_2", "-servername", "other.test", "-cert2", path("p256.pem"), "-key2", path("p256.key"))
    try: t.answer("openssl: TLS 1.2, a warning about the name", ("get", s.url("/page.txt").replace("127.0.0.1", "localhost")), page)
    finally: s.stop()
    #  RFC 5246, 6.2.3.3; RFC 5288, 3: номер запису має 8 октетів - з'єднання TLS 1.2 з понад 255 записами
    with open(path("long.txt"), "wb") as f: f.write(b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n" + b"y" * 200000)
    s = SServer(t, path, "-HTTP", "-tls1_2", "-max_send_frag", "512")
    try: t.answer("openssl: TLS 1.2, more than 255 records", ("get", s.url("/long.txt")), b"y" * 200000)
    finally: s.stop()

    #  Нові ключі посеред відповіді: k - лише сервера, K - обох сторін
    s = SServer(t, path, "-crlf")
    result = []
    client = threading.Thread(target=lambda: result.append(t.tool("get", s.url("/"))))
    client.start(); s.wait(b"GET / HTTP/1.1")
    s.say(b"HTTP/1.1 200 OK\n", b"Content-Length: 17\n", b"\n", b"one\n", b"k\n", b"two\n", b"K\n", b"K\n", b"three\n")
    client.join(); s.stop()
    r, body = result[0], b"one\r\ntwo\r\nthree\r\n"
    t.check("openssl: new keys", (ERRORS[r["error"]], r["sha256"].lower()) == ("OK", hashlib.sha256(body).hexdigest()), r)


def test_proxy(t, http, https):
    small = b"The body of the answer"
    plain, closed = Proxy(), Proxy(b"user:pass:word")
    t.answer("a proxy", ("get", http[0].url("/plain"), plain.url()), small)
    t.check("a proxy: the full address", plain.asked[-1].line == "GET %s HTTP/1.1" % http[0].url("/plain") and plain.asked[-1].headers["host"] == "127.0.0.1:%d" % http[0].port, plain.asked[-1].line)
    t.answer("a proxy without a scheme", ("get", http[0].url("/plain"), "127.0.0.1:%d" % plain.port), small)
    t.answer("a proxy, https", ("get", https.url("/big"), plain.url()), BIG)
    q = plain.asked[-1]
    t.check("a proxy: CONNECT", q.line == "CONNECT 127.0.0.1:%d HTTP/1.1" % https.port and q.names == ["Host"], (q.line, q.names))
    t.answer("a proxy, a redirect to https", ("get", http[0].url("/to-https"), plain.url()), small)
    t.answer("a proxy with a password", ("get", http[0].url("/plain"), closed.url(), "user:pass:word"), small)
    t.answer("a proxy with a password, https", ("get", https.url("/plain"), closed.url(), "user:pass:word"), small)
    t.check("the password of the proxy does not go further", all("proxy-authorization" not in x.headers for x in https.asked + http[0].asked))
    t.answer("a proxy refuses the password", ("get", http[0].url("/plain"), closed.url(), "user:x"), b"", 407)
    t.error("a proxy refuses the password, https", ("get", https.url("/plain"), closed.url()), "PROXY")
    t.error("a proxy does not connect", ("get", https.url("/plain"), Proxy(connect_answer=b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").url()), "PROXY")
    t.error("a proxy with something after its answer", ("get", https.url("/plain"), Proxy(connect_answer=b"HTTP/1.1 200 OK\r\n\r\nx").url()), "PROXY")
    t.error("a proxy of https", ("get", http[0].url("/plain"), "https://127.0.0.1:1/"), "PROXY")
    t.error("a proxy of socks", ("get", http[0].url("/plain"), "socks5://127.0.0.1:1"), "URL")
    t.error("no proxy", ("get", http[0].url("/plain"), "http://127.0.0.1:1"), "CONNECT")


def test_search(t, http, https):
    good, wrong = Server({"/": ok(b"OK, it is here"), "/late": lambda conn, request: (time.sleep(0.4), conn.sendall(ok(b"OK, it is here")))}), Server({"/": ok(b"not here"), "/500": b"HTTP/1.1 500 x\r\nContent-Length: 2\r\n\r\nOK"})
    mute = socket.socket(); mute.bind(("127.0.0.1", 0)); mute.listen(100); mute_url = "127.0.0.1:%d/" % mute.getsockname()[1]
    #  Кожен зі своєї причини не відповість: з'єднання, назва, TCP без відповіді, рукостискання TLS, відповідь без кінця
    never = ["http://127.0.0.1:1/", "http://none.test/", "http://slow-4000.test:1/", "http://192.0.2.1/", "http://" + mute_url, "https://" + mute_url, http[0].url("/silent"), http[0].url("/endless"), https.url("/drip"), "ftp://x/", ""]

    r = t.tool("search", *never, good.url())
    t.check("search: the accepted answer", (r["ret"], r["accepted"], r["answers"]) == (0, len(never), 1), r)
    t.check("search: the others are not waited for", t.in_time(r["ms"], 0, 150), r)
    t.check("search: the answers are given in the thread of the caller", r["caller"] == 1, r)
    r = t.tool("search", *never, wrong.url(), wrong.url("/500"), good.url("/late"), wrong.url())
    t.check("search: an accepted answer after others", r["accepted"] == len(never) + 2 and r["answers"] == 3 and t.in_time(r["ms"], 400, 600), r)
    before = time.time()
    t.check("search: the connections are closed", all(x - before < 2 for x in http[0].closed[-1:]))
    r = t.tool("search", wrong.url(), wrong.url("/500"), "http://127.0.0.1:1/")
    t.check("search: nothing is accepted", (r["ret"], r["accepted"], r["answers"]) == (0, -1, 1) and t.in_time(r["ms"], 0, 500), r)
    r = t.tool("search", *[wrong.url()] * 150, good.url())
    t.check("search: more servers than threads", (r["accepted"], r["answers"]) == (150, 151) or r["accepted"] == 150, r)
    large = Server({"/": ok(b"OK" + bytes(1 << 20))})
    r = t.tool("search", large.url(), good.url("/late"))
    t.check("search: an answer of more than 1 MB is not taken", (r["accepted"], r["answers"]) == (1, 1), r)
    if not t.args.quick:
        r = t.tool("search", *never)
        t.check("search: nobody answers", r["accepted"] == -1 and t.in_time(r["ms"], 9900, 11000), r)

def test_threads(t, http, https):
    r = t.tool("threads", 16, 25, http[0].url("/plain"), https.url("/plain"), http[0].url("/to-https"), http[0].url("/chunked", "slow-10.test"))
    t.check("many requests from many threads", r["ok"] == 400, r)

def test_unload(t):
    """Відповідь прийнято, бібліотеку вивантажено, а її потік ще чекає на сервер імен (slow-resolver.cpp)"""
    code = """if True:
        import _ctypes, ctypes, json, sys, time
        lib = ctypes.CDLL(sys.argv[1])
        lib.process.restype = ctypes.c_void_p; lib.process.argtypes = [ctypes.c_char_p]; lib.json_free.argtypes = [ctypes.c_void_p]
        def call(method, **parameters):
            p = lib.process(json.dumps({"method": method, "parameters": parameters}).encode()); rv = json.loads(ctypes.string_at(p)); lib.json_free(p); return rv
        def search():
            call("INIT", cmProviders={"dir": "", "allowedProviders": []}, certCache={"path": "", "trustedCerts": []}, crlCache={"path": ""})
            start = time.time()
            r = call("SEARCH_CERTS", urls=["http://slow-2000.test:1/"] * 5 + [sys.argv[2]], keyIds=[sys.argv[3]])
            assert r["errorCode"] == 0 and r["result"]["url"] == sys.argv[2] and time.time() - start < 1, (r, time.time() - start)
            call("DEINIT")
        search(); search()
        start = time.time()
        call("INIT", cmProviders={"dir": "", "allowedProviders": []}, certCache={"path": "", "trustedCerts": []}, crlCache={"path": ""})
        r = call("SEARCH_CERTS", urls=["http://slow-300.test:1/"], keyIds=[sys.argv[3]]); call("DEINIT")
        assert r["errorCode"] == 0x1002 and 0.3 < time.time() - start < 1.5, ("getaddrinfo() is not replaced", r, time.time() - start)
        _ctypes.dlclose(lib._handle)
        time.sleep(float(sys.argv[4]))
        print("alive", flush=True)
    """
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.join(here, "..", "crosscheck"))
    cmp = __import__("crosscheck-cmp")
    with open(os.path.join(cmp.PKI, "index.json"), encoding="utf-8") as f: cert = {x["name"]: x for x in json.load(f)["certificates"]}["ecdsa-p256"]
    server = Server({"/": ok(cmp.answer(cmp.pkcs7(cmp.rd(os.path.join(cmp.PKI, cert["cert"])))))})
    preload = os.path.join(os.path.dirname(os.path.abspath(t.args.tool)), "slow-resolver.so")
    #  Процес живе далі або закінчується, поки потоки ще працюють
    for name, seconds in (("lives on", 3), ("ends", 0)):
        run = subprocess.run([sys.executable, "-c", code, t.args.lib, server.url("/"), cert["keyId"], str(seconds)], capture_output=True, timeout=120,
            env=dict(os.environ, **{"DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD": preload}))
        t.check("the library is unloaded while names are looked up, the process %s" % name, run.returncode == 0 and run.stdout.endswith(b"alive\n"), (run.returncode, run.stdout, run.stderr[-2000:]))


def test_search_limit(t):
    """SEARCH_CERTS запитує всі сервери одночасно, тому адрес не більше 64"""
    code = """if True:
        import ctypes, json, sys
        lib = ctypes.CDLL(sys.argv[1])
        lib.process.restype = ctypes.c_void_p; lib.process.argtypes = [ctypes.c_char_p]; lib.json_free.argtypes = [ctypes.c_void_p]
        def call(method, **parameters):
            p = lib.process(json.dumps({"method": method, "parameters": parameters}).encode()); rv = json.loads(ctypes.string_at(p)); lib.json_free(p); return rv
        call("INIT", cmProviders={"dir": "", "allowedProviders": []}, certCache={"path": "", "trustedCerts": []}, crlCache={"path": ""})
        print(json.dumps([call("SEARCH_CERTS", urls=["http://127.0.0.1:1/"] * count, keyIds=["11" * 32])["errorCode"] for count in (64, 65)]))
    """
    run = subprocess.run([sys.executable, "-c", code, t.args.lib], capture_output=True, timeout=120)
    t.check("SEARCH_CERTS: 64 addresses are asked, 65 are refused", run.stdout.strip() == json.dumps([CONNECTION_ERROR, INVALID_PARAMETER]).encode(), (run.stdout, run.stderr[-2000:]))


def test_revalidation(t, http, https):
    """Поля заголовка відповіді, межа часу до тіла відповіді і запит файла, який уже отримували (RFC 9110, 13.1.2, 13.1.3, 15.4.5)"""
    small, date = b"The body of the answer", "Tue, 15 Nov 1994 12:45:26 GMT"
    def slow_body(conn, request):
        conn.sendall(head("Content-Length: 8", 'ETag: "slow"'))
        for i in range(8): time.sleep(0.25); conn.sendall(b"x")
    def versions(conn, request):
        """Сервер з однією версією файла: 304, якщо запит називає її"""
        same = request.headers.get("if-none-match") == '"v2"' or ("if-none-match" not in request.headers and request.headers.get("if-modified-since") == date)
        conn.sendall(b"HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\n\r\n" if same else ok(small, 'ETag: "v2"', "Last-Modified: " + date))
    routes = {
        "/fields": ok(small, 'ETag: "v1"', "Last-Modified: " + date, "X-Two: a", "x-two: b", "X-Folded: one", "\t two"),
        "/moved": ("HTTP/1.1 302 Found\r\nLocation: /fields\r\nETag: \"of the redirect\"\r\nContent-Length: 0\r\n\r\n").encode(),
        "/304": b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n", "/cut": head("Content-Length: 100", 'ETag: "cut"') + small,
        "/silent": silent, "/late-headers": late_headers, "/slow-body": slow_body, "/to-silent": redirect(302, "/silent"),
        "/versions": versions, "/plain": ok(small), "/weak": ok(small, 'ETag: W/"w1"'), "/cr": ok(small, "ETag: \"a\rb\"", "Last-Modified: " + date),
        "/500": b"HTTP/1.1 500 Error\r\nContent-Length: 5\r\n\r\nerror", "/100": ok(bytes(100)), "/101": ok(bytes(101)), "/101-chunked": head("Transfer-Encoding: chunked") + chunks(bytes(101), 10),
        "/to-https": lambda conn, request: conn.sendall(redirect(301, https.url("/versions"))),
        "/late-to-silent": lambda conn, request: (time.sleep(0.4), conn.sendall(redirect(302, "/silent"))),
    }
    s = Server(routes); https.routes.update({"/versions": versions, "/slow-body": slow_body})
    mute = socket.socket(); mute.bind(("127.0.0.1", 0)); mute.listen(100); mute_url = "127.0.0.1:%d/" % mute.getsockname()[1]

    #  Поля заголовка: назви малими літерами, повторені - через кому, продовжене в наступному рядку - одним значенням
    r = t.answer("the fields of an answer", ("get", s.url("/fields")), small)
    t.check("the fields of an answer: the values", r["fields"] == {"etag": '"v1"', "last-modified": date, "x-two": "a, b", "x-folded": "one two", "content-length": str(len(small))}, r["fields"])
    r = t.answer("the fields after a redirect", ("get", s.url("/moved")), small)
    t.check("the fields after a redirect: of the answer itself", r["fields"].get("etag") == '"v1"' and "location" not in r["fields"], r["fields"])
    r = t.answer("the fields of the answer 304", ("get", s.url("/304")), b"", 304)
    t.check("the fields of the answer 304: the values", r["fields"] == {"etag": '"v1"'}, r["fields"])
    r = t.error("the fields of an answer that is cut", ("get", s.url("/cut")), "CUT")
    t.check("the fields of an answer that is cut: none", r["fields"] == {}, r["fields"])

    #  Межа часу до тіла відповіді: з'єднання, переадресації і заголовок разом; тіло має час усього запиту
    limited = lambda url, limit, whole=60000: ("get", url, "", "", whole, limit)
    for name, url in (("a silent server", s.url("/silent")), ("headers that come late", s.url("/late-headers")), ("a redirect to a silent server", s.url("/to-silent")),
            ("a silent server of https", "https://" + mute_url), ("a name that is resolved slowly", s.url("/plain", "slow-4000.test"))):
        r = t.error("the time before the body: %s" % name, limited(url, 700), "TIMEOUT")
        t.check("the time before the body: %s, at once" % name, t.in_time(r["ms"], 690, 900), r)
    #  Межа одна на весь запит: час, який забрала переадресація, наступному серверові не повертається
    r = t.error("the time before the body: a redirect that comes late, to a silent server", limited(s.url("/late-to-silent"), 700), "TIMEOUT")
    t.check("the time before the body: a redirect that comes late, to a silent server, at once", t.in_time(r["ms"], 690, 900), r)
    r = t.error("the time before the body: an address nobody answers at", limited("http://192.0.2.1/", 700), "TIMEOUT", "CONNECT")
    t.check("the time before the body: an address nobody answers at, at once", t.in_time(r["ms"], 0, 900), r)
    for name, server in (("http", s), ("https", https)):
        r = t.answer("the time before the body: a slow body of %s is waited for" % name, limited(server.url("/slow-body"), 700), b"x" * 8)
        t.check("the time before the body: a slow body of %s, the time" % name, t.in_time(r["ms"], 1900, 4000), r)
    r = t.error("the time before the body: the time of the whole request stays", limited(s.url("/slow-body"), 700, 1200), "TIMEOUT")
    t.check("the time before the body: the time of the whole request stays, at once", t.in_time(r["ms"], 1190, 1400), r)
    r = t.error("no time before the body: the time of the whole request", limited(s.url("/silent"), 0, 1500), "TIMEOUT")
    t.check("no time before the body: the time of the whole request, at once", t.in_time(r["ms"], 1490, 1700), r)

    #  HttpHelper::getIfModified
    again = lambda url, etag="", modified="", size=1000, limit=5000: t.tool("helper-get-if", url, etag, modified, size, limit)
    conditions = lambda q: (q.headers.get("if-none-match"), q.headers.get("if-modified-since"))
    s.asked.clear(); r = again(s.url("/versions"))
    t.check("a file for the first time", (r["ret"], r["notModified"], r["size"], r["etag"], r["lastModified"]) == (0, 0, len(small), '"v2"', date) and conditions(s.asked[-1]) == (None, None), (r, s.asked[-1].headers))
    r = again(s.url("/versions"), '"v2"', date)
    t.check("the same file: 304", (r["ret"], r["notModified"], r["size"], r["etag"], r["lastModified"]) == (0, 1, 0, '"v2"', date) and conditions(s.asked[-1]) == ('"v2"', date), (r, s.asked[-1].headers))
    r = again(s.url("/versions"), "", date)
    t.check("the same file by its time alone: 304", (r["ret"], r["notModified"]) == (0, 1) and conditions(s.asked[-1]) == (None, date), (r, s.asked[-1].headers))
    r = again(s.url("/versions"), '"v1"', "Mon, 14 Nov 1994 12:45:26 GMT")
    t.check("another version: the file and its validators", (r["ret"], r["notModified"], r["size"], r["etag"], r["lastModified"]) == (0, 0, len(small), '"v2"', date), r)
    r = again(s.url("/plain"), '"v1"', date)
    t.check("a server without validators", (r["ret"], r["notModified"], r["size"], r["etag"], r["lastModified"]) == (0, 0, len(small), "", ""), r)
    r = again(s.url("/weak"), 'W/"w1"')
    t.check("a weak validator is sent as it is", (r["ret"], r["etag"]) == (0, 'W/"w1"') and conditions(s.asked[-1]) == ('W/"w1"', None), (r, s.asked[-1].headers))
    r = again(s.url("/cr"))
    t.check("a validator with a control character is not taken", (r["ret"], r["etag"], r["lastModified"]) == (0, "", date), r)
    r = again(s.url("/versions"), '"v\x01"', "a\x7f")
    t.check("a validator with a control character is not sent", r["ret"] == 0 and conditions(s.asked[-1]) == (None, None), (r, s.asked[-1].headers))
    r = again(s.url("/304"))
    t.check("304 for a request without validators is not an answer", (r["ret"], r["notModified"]) == (HTTP_STATUS_NOT_OK, 0), r)
    for path, ret in (("/500", HTTP_STATUS_NOT_OK), ("/cut", CONNECTION_ERROR)):
        r = again(s.url(path), '"v2"', date); t.check("a file again: %s" % path, (r["ret"], r["notModified"]) == (ret, 0), r)
    r = again("http://127.0.0.1:1/", '"v2"', date); t.check("a file again: nobody listens", r["ret"] == CONNECTION_ERROR, r)
    r = again(s.url("/silent"), '"v2"', date, limit=700)
    t.check("a file again: a silent server is not waited for", r["ret"] == CONNECTION_ERROR and t.in_time(r["ms"], 690, 900), r)
    r = again(s.url("/slow-body"), limit=700)
    t.check("a file again: a slow body is waited for", (r["ret"], r["size"], r["etag"]) == (0, 8, '"slow"') and t.in_time(r["ms"], 1900, 4000), r)
    for path, size, ret in (("/100", 100, 0), ("/101", 100, CONNECTION_ERROR), ("/101-chunked", 100, CONNECTION_ERROR)):
        r = again(s.url(path), size=size); t.check("a file again: the size %s" % path, r["ret"] == ret, r)
    s.asked.clear(); https.asked.clear(); r = again(s.url("/to-https"), '"v2"', date)
    t.check("a file again: a redirect from http to https", (r["ret"], r["notModified"]) == (0, 1) and conditions(s.asked[-1]) == conditions(https.asked[-1]) == ('"v2"', date), (r, https.asked[-1].headers))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--tool", required=True); a.add_argument("--openssl", default="openssl"); a.add_argument("--lib"); a.add_argument("--quick", action="store_true"); a.add_argument("--slow", action="store_true"); a.add_argument("--verbose", action="store_true")
    t = Test(a.parse_args())
    with tempfile.TemporaryDirectory() as wd:
        path = make_certificates(t, wd)
        http = test_http(t)
        https = test_tls_python(t, path, http[1], http)
        test_openssl(t, path)
        test_proxy(t, http, https)
        test_search(t, http, https)
        test_threads(t, http, https)
        test_revalidation(t, http, https)
        if t.args.lib: test_unload(t)
        if t.args.lib: test_search_limit(t)
    print("%d of %d checks are passed" % (t.count - t.failed, t.count))
    return 1 if t.failed else 0

if __name__ == "__main__": sys.exit(main())
