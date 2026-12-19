"""Disposable image qualification. The provider mode serves only scripted replies."""
from contextlib import contextmanager
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from zipfile import ZIP_DEFLATED, ZipFile

PG_VERSION = 18
NODE_VERSION = "v26.15.1"
BOOKS = {
    "fr": "Élodie et Rémi attendent devant le moulin. Élodie garde la clef du pont. Rémi est son cousin. "
    "Lorsque la pluie tombe sur la place, les deux enfants referment la porte et suivent le chemin qui longe la rivière. "
    "Le village demeure tranquille pendant que le vent souffle dans les arbres.",
    "en": "Alice and Mary are standing near the old mill. They closed the wooden door when the rain began. "
    "On the other side of the river, the villagers watch the birds gather along the path. "
    "Then the children walk back to the house with the key in their hands.",
    "es": "Clara y Marta esperan frente al viejo molino. Cerraron la puerta de madera cuando empezó la lluvia. "
    "Al otro lado del río, los vecinos del pueblo miran a los pájaros junto al camino. "
    "Después las dos niñas vuelven a la casa con la llave entre sus manos.",
    "hu": "Anna és Mária a régi malom előtt várnak. Amikor megeredt az eső, bezárták a nehéz faajtót. "
    "A folyó túloldalán a falu lakói figyelik a madarakat a keskeny ösvény mellett. "
    "Azután a két gyerek a kulccsal együtt visszamegy a házba.",
}
SUMMARY = "Élodie garde la clef du pont. Rémi retrouve sa cousine au moulin."


def epub(path, language, paragraphs):
    title = path.stem
    text = "".join(f"<p>{escape(BOOKS[language])}</p>" for _ in range(paragraphs))
    with ZipFile(path, "w", ZIP_DEFLATED) as book:
        book.writestr("mimetype", "application/epub+zip", compress_type=0)
        book.writestr("META-INF/container.xml", '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
                      '<rootfiles><rootfile full-path="book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>')
        book.writestr("book.opf", f'<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id">'
                      '<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
                      f'<dc:identifier id="id">urn:fixture:{title}</dc:identifier><dc:title>{title}</dc:title>'
                      f'<dc:language>{language}</dc:language><meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata>'
                      '<manifest><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>'
                      '<item id="text" href="text.xhtml" media-type="application/xhtml+xml"/></manifest>'
                      '<spine><itemref idref="text"/></spine></package>')
        book.writestr("nav.xhtml", '<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">'
                      '<head><title>Contents</title></head><body><nav epub:type="toc"><ol><li>'
                      '<a href="text.xhtml">1</a></li></ol></nav></body></html>')
        book.writestr("text.xhtml", f'<html xmlns="http://www.w3.org/1999/xhtml" lang="{language}">'
                      f"<head><title>1</title></head><body><h1>1</h1>{text}</body></html>")


def completion(system):
    if system.startswith("You build the cast"):
        return {"narrator": None, "found": ["Élodie", "Rémi"], "entries": [
            {"name": "Élodie", "aliases": [], "kind": "character", "what": "Garde la clef du pont"},
            {"name": "Rémi", "aliases": [], "kind": "character", "what": "Cousin d’Élodie"}]}
    if system.startswith("Below is the cast"):
        return {"groups": []}
    if system.startswith("Below are characters"):
        assert "French" in system
        return {"lines": {"Élodie": "Gardienne de la clef du pont", "Rémi": "Cousin d’Élodie"}}
    if system.startswith("You keep a short profile"):
        assert "French" in system
        return {"profiles": [{"name": "Élodie", "profile": "Élodie garde la clef du pont."}]}
    if system.startswith("You write a short summary"):
        assert "French" in system
        return {"summary": SUMMARY}
    if '"relations"' in system:
        return {"relations": []}
    raise ValueError("Unexpected qualification prompt")


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path != "/v1/models":
            self.send_error(404)
            return
        self.send_json({"object": "list", "data": [{"id": "fixture-text", "object": "model"}]})

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if self.path != "/v1/chat/completions" or not 0 < size < 2_000_000:
            self.send_error(400)
            return
        try:
            request = json.loads(self.rfile.read(size))
            assert request["model"] == "fixture-text"
            answer = completion(next(item["content"] for item in request["messages"] if item["role"] in ("system", "developer")))
        except (ValueError, KeyError, AssertionError, StopIteration):
            self.send_error(422, "Unknown fixture request")
            return
        self.send_json({"id": "fixture", "object": "chat.completion", "model": "fixture-text",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps(answer)}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 30, "total_tokens": 130}})


# Send HTTP from within the tested container. The isolated bridge has no published ports.
HTTP = """
import json, sys, urllib.request, urllib.error, base64
method,url,headers,body=json.load(sys.stdin)
req=urllib.request.Request(url,method=method,headers=headers,data=body.encode() if body is not None else None)
with urllib.request.build_opener(urllib.request.ProxyHandler({})) as client:
    try:
        reply=client.open(req,timeout=10)
    except urllib.error.HTTPError as error:
        reply=error
    with reply:
        print(json.dumps([reply.status,base64.b64encode(reply.read()).decode()]))
"""


def docker(*args, data=None, check=True):
    return subprocess.run(("docker", *args), input=data, text=True, capture_output=True, check=check, timeout=160)


def wait(condition, label, timeout=150):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        result = condition()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError(f"Timed out waiting for {label}")


class Stack:
    def __init__(self, path, db_image):
        self.path = path
        self.db_image = db_image
        self.name = f"fr-beta-{secrets.token_hex(5)}"
        self.app = f"{self.name}-app"
        self.mock = f"{self.name}-fixture"
        self.db = f"{self.name}-db"
        self.app_volume = f"{self.name}-data"
        self.db_volume = f"{self.name}-pg"
        self.password = secrets.token_hex(24)
        self.setup_key = secrets.token_hex(32)
        self.creds = {"username": "beta-fixture", "password": "Aa1!" + secrets.token_hex(18)}

    def configure(self):
        self.path.mkdir()
        (self.path / "books").mkdir()
        for language in BOOKS:
            epub(self.path / "books" / f"Fixture-{language}.epub", language, 180)
        epub(self.path / "books/Fixture-short.epub", "fr", 1)
        self.write_env("db.env", {
            "POSTGRES_USER": "bookorbit", "POSTGRES_PASSWORD": self.password, "POSTGRES_DB": "bookorbit",
            "PGDATA": "/var/lib/postgresql/data/pgdata",
        })
        self.write_env("app.env", {
            "DATABASE_URL": f"postgres://bookorbit:{self.password}@postgres:5432/bookorbit",
            "HOST": "0.0.0.0", "NODE_ENV": "production", "APP_URL": "http://127.0.0.1:3000",
            "CLIENT_URL": "http://127.0.0.1:3000", "JWT_SECRET": secrets.token_hex(32),
            "JWT_EXPIRES_IN": "15m", "JWT_REFRESH_EXPIRES_IN": "7d", "SETUP_BOOTSTRAP_TOKEN": self.setup_key,
            "AI_ENCRYPTION_KEY": secrets.token_hex(32), "LIBRARY_BROWSE_ROOT": "/books",
            "METADATA_PROVIDER_DIRECTORY_URL": "off", "DISABLE_LOCAL_AUTH": "false",
        })

    def write_env(self, name, values):
        path = self.path / name
        path.touch(mode=0o600)
        path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))

    def sql(self, query):
        return docker("exec", self.db, "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-U", "bookorbit", "-d", "bookorbit", "-c", query).stdout.strip()

    def start_db(self):
        docker("network", "create", "--internal", self.name)
        assert docker("network", "inspect", "-f", "{{.Internal}}", self.name).stdout.strip() == "true"
        docker("run", "-d", "--pull=never", "--name", self.db, "--network", self.name, "--network-alias", "postgres",
               "--env-file", str(self.path / "db.env"), "-v", f"{self.db_volume}:/var/lib/postgresql/data", self.db_image)
        wait(lambda: docker("exec", self.db, "pg_isready", "-h", "127.0.0.1", "-U", "bookorbit", "-d", "bookorbit", check=False).returncode == 0, "PostgreSQL")
        assert int(self.sql("show server_version_num")) // 10000 == PG_VERSION

    def start_app(self, image):
        docker("run", "-d", "--pull=never", "--name", self.app, "--network", self.name,
               "--env-file", str(self.path / "app.env"), "-v", f"{self.app_volume}:/data",
               "-v", f"{self.path / 'books'}:/books:ro", image)
        wait(lambda: self.request("/api/v1/health", tolerate=True), "application health", timeout=230)
        wait(lambda: docker("inspect", "-f", "{{.State.Health.Status}}", self.app).stdout.strip() == "healthy",
             "image healthcheck", timeout=90)

    def stop_app(self):
        docker("stop", "-t", "30", self.app)
        state = json.loads(docker("inspect", "-f", "{{json .State}}", self.app).stdout)
        assert not state["Running"] and not state["OOMKilled"] and state["ExitCode"] in (0, 143)
        docker("rm", self.app)

    def start_mock(self, image):
        docker("run", "-d", "--pull=never", "--name", self.mock, "--network", self.name, "--network-alias", "fixture",
               "--entrypoint", "python3", "-v", f"{Path(__file__).resolve()}:/tmp/smoke.py:ro", image, "/tmp/smoke.py", "provider")

    def request(self, path, method="GET", body=None, token=None, expected=200, raw=False, tolerate=False, headers=None):
        import base64

        fields = {"Accept": "application/json", **(headers or {})}
        if token:
            fields["Authorization"] = f"Bearer {token}"
        if body is not None:
            fields["Content-Type"] = "application/json"
        data = json.dumps([method, "http://127.0.0.1:3000" + path, fields, json.dumps(body) if body is not None else None])
        result = docker("exec", "-i", self.app, "python3", "-c", HTTP, data=data, check=False)
        if result.returncode:
            if tolerate:
                return None
            raise RuntimeError(f"HTTP transport failed for {method} {path}")
        status, content = json.loads(result.stdout)
        if status != expected:
            if tolerate:
                return None
            raise RuntimeError(f"{method} {path} returned {status}, expected {expected}")
        decoded = base64.b64decode(content)
        return decoded if raw else json.loads(decoded) if decoded else {}

    def frontend(self):
        html = self.request("/", raw=True)
        js = re.search(rb'<script[^>]+src="(/[^"]+\.js)"', html)
        assert js and len(self.request(js[1].decode(), raw=True)) > 1024

    def setup(self):
        assert self.request("/api/v1/auth/setup-status")["needsSetup"]
        self.request("/api/v1/auth/setup", "POST", {**self.creds, "name": "Beta Fixture", "email": "beta@example.invalid"},
                     expected=201, headers={"x-setup-token": self.setup_key})
        return self.login()

    def login(self):
        token = self.request("/api/v1/auth/login", "POST", self.creds)["accessToken"]
        assert self.request("/api/v1/auth/me", token=token)["username"] == self.creds["username"]
        return token

    def check_runtime(self, platform):
        state = json.loads(docker("inspect", self.app).stdout)[0]
        image = json.loads(docker("image", "inspect", state["Image"]).stdout)[0]
        assert state["Image"] == platform["config_digest"] and image["RootFS"]["Layers"] == platform["diff_ids"]
        assert docker("exec", self.app, "node", "--version").stdout.strip() == NODE_VERSION
        docker("exec", self.app, "sh", "-ec",
               'test -s /app/LICENSE && test -s /app/NOTICE && test -s /app/ADDITIONAL_TERMS.md; '
               'for path in /app/.env /app/server/.env /app/client/.env /root/.docker/config.json /app/local /app/.git; do test ! -e "$path"; done')
        return {"node": NODE_VERSION,
                "apk": docker("exec", self.app, "apk", "info", "-v").stdout.splitlines(),
                "python": json.loads(docker("exec", self.app, "/opt/bookorbit-python/bin/python", "-c",
                                            "import importlib.metadata as m,json;print(json.dumps(sorted((d.metadata['Name'],d.version) for d in m.distributions())))").stdout)}

    def ledger(self):
        return self.sql("select hash || '|' || created_at from drizzle.__drizzle_migrations order by id").splitlines()

    def fresh(self, image, platform):
        self.start_app(image)
        versions = self.check_runtime(platform)
        self.frontend()
        token = self.setup()

        def api(path, method="GET", body=None, **kw):
            return self.request("/api/v1/" + path, method, body, token=token, **kw)

        assert api("admin/ai/connections") == []
        library = api("libraries", "POST", {"name": "Synthetic beta library", "icon": "lucide:book-open", "folders": ["/books"],
                                           "watch": False, "readOnly": True, "allowedFormats": ["epub"]}, expected=201)["id"]

        def scan_done():
            history = api(f"scanner/libraries/{library}/scan-history")
            return history and history[0]["status"] == "completed"

        wait(scan_done, "synthetic library scan", 150)
        books = api(f"libraries/{library}/books", "POST", {}, expected=201)
        assert books["total"] == 5
        paths = {book["title"]: f'books/{book["id"]}/story-guide' for book in books["items"]}
        api("admin/ai/settings/features/story-guides", "PUT", {"enabled": True, "confirmPrivacy": True})
        for language in BOOKS:
            route = paths[f"Fixture-{language}"]
            wait(lambda: api(route)["textKey"], f"{language} extraction")
            assert api(route)["build"] == {"allowed": True}
        short = paths["Fixture-short"]
        wait(lambda: api(short)["textKey"], "short extraction")
        assert api(short, "POST", {"kind": "build"}, expected=409)["build"] == {"allowed": False, "reason": "too-short"}
        french = paths["Fixture-fr"]
        text_key = api(french)["textKey"]
        assert re.fullmatch(r"[a-f0-9]{64}", text_key)
        self.start_mock(image)
        connection = api("admin/ai/connections", "POST", {"name": "Scripted fixture", "apiType": "openai-chat",
                         "baseUrl": "http://fixture:8080/v1", "maxParallel": 1}, expected=201)["id"]
        api("admin/ai/settings/slots", "PUT", {slot: {"connectionId": connection, "model": "fixture-text",
            "prices": {"input": 0, "output": 0}} for slot in ("fast", "careful")})
        api(french, "POST", {"kind": "build"}, expected=202)

        def guide_done():
            status = api(french)
            if status["guide"]:
                return status["guide"]
            if status["job"] and status["job"]["status"] in ("failed", "paused", "cancelled"):
                raise RuntimeError(f'Scripted build ended in {status["job"]["status"]}')
            return None

        wait(guide_done, "scripted French guide", 180)
        import base64

        encoded = self.sql(f"select encode(payload, 'base64') from ai_artifacts where feature='story-guides' and subject_key='{text_key}'")
        guide = json.loads(gzip.decompress(base64.b64decode(encoded)))
        assert guide["format"] == 1 and guide["language"] == "fr"
        assert {"Élodie", "Rémi"} <= {entity["name"] for entity in guide["entities"]}
        assert SUMMARY in [summary["text"] for summary in guide["summaries"]]
        self.stop_app()
        self.start_app(image)
        assert self.request("/api/v1/" + french, token=self.login())["guide"]["format"] == 1
        assert encoded == self.sql(f"select encode(payload, 'base64') from ai_artifacts where feature='story-guides' and subject_key='{text_key}'")
        return {"frontend": True, "authentication": True, "eligible": list(BOOKS), "short_refused": True,
                "guide_format": 1, "guide_language": "fr", "guide_persisted_after_recreation": True, "runtime": versions}

    def cleanup(self):
        owned = [(("container",), name) for name in (self.app, self.mock, self.db)]
        owned.extend((("volume",), name) for name in (self.app_volume, self.db_volume))
        owned.append((("network",), self.name))
        for kind, name in owned:
            if docker(*kind, "inspect", name, check=False).returncode == 0:
                if kind == ("container",):
                    docker("stop", "-t", "30", name, check=False)
                    docker(*kind, "rm", "--force", name, check=False)
                else:
                    docker(*kind, "rm", name, check=False)
        if any(docker(*kind, "inspect", name, check=False).returncode == 0 for kind, name in owned):
            raise RuntimeError("Owned disposable Docker resources remain after cleanup")


@contextmanager
def isolated(path, db):
    stack = Stack(path, db)
    try:
        stack.configure()
        stack.start_db()
        yield stack
    finally:
        stack.cleanup()


def expected_ledger(source):
    migrations = source / "server/src/db/migrations"
    journal = json.loads((migrations / "meta/_journal.json").read_text())
    return [f"{hashlib.sha256((migrations / (row['tag'] + '.sql')).read_bytes()).hexdigest()}|{row['when']}"
            for row in journal["entries"]]


def qualify(image, db, upgrade, source, metadata, report):
    platform = json.loads(Path(metadata).read_text())
    expected = expected_ledger(Path(source))
    with tempfile.TemporaryDirectory() as tmp:
        with isolated(Path(tmp) / "fresh", db) as stack:
            result = stack.fresh(image, platform)
            assert stack.ledger() == expected
            stack.stop_app()
        with isolated(Path(tmp) / "upgrade", db) as stack:
            stack.start_app(upgrade)
            stack.setup()
            before = stack.ledger()
            assert 0 < len(before) <= len(expected) and before == expected[:len(before)]
            stack.stop_app()
            stack.start_app(image)
            stack.login()
            stack.frontend()
            assert stack.ledger() == expected
            stack.stop_app()
    result.update(upgrade_starting_rows=len(before), migration_rows=len(expected), shutdown=True,
                  ledger_sha256=hashlib.sha256("\n".join(expected).encode()).hexdigest())
    Path(report).write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["provider"]:
        HTTPServer(("0.0.0.0", 8080), Provider).serve_forever()
    else:
        try:
            qualify(*sys.argv[1:])
        except subprocess.CalledProcessError:
            raise SystemExit("A disposable Docker command failed. Command output is withheld because it can contain fixture secrets.") from None
