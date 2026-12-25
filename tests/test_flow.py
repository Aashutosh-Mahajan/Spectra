"""The taint tracker: it must find real flows and stay quiet on the safe versions."""

import textwrap

import pytest

from spectra_audit.engine import flow
from spectra_audit.engine.flow import Tracker, to_findings
from spectra_audit.engine.syntax import Syntax


def flows(*files: tuple[str, str, str]) -> list:
    parsed = [Syntax(path, lang, textwrap.dedent(code)) for path, lang, code in files]
    lines = {path: textwrap.dedent(code).split("\n") for path, _, code in files}
    return to_findings(Tracker(parsed).run(), lambda p, n: lines[p][n - 1])


def kinds(lang: str, code: str, path: str = "app/main.x") -> list[str]:
    return sorted(f.rule.removeprefix("flow-") for f in flows((path, lang, code)) if f.confidence != "low")


def test_long_option_lists_are_scanned_once(monkeypatch):
    option = flow._OPTION
    calls = 0

    class Count:
        @staticmethod
        def fullmatch(word):
            nonlocal calls
            calls += 1
            return option.fullmatch(word)

    monkeypatch.setattr(flow, "_OPTION", Count)
    words = '"-e", ' * 500
    code = f'def view(request):\n    subprocess.run(["sh", "-c", request.args["x"]] if flag else ["tool", {words}])'
    assert "command" in kinds("python", code)
    assert 0 < calls < 500


def test_nested_shell_calls_are_evaluated_once_per_walk(monkeypatch):
    original = flow._Walker._call
    calls = 0

    def count(self, node):
        nonlocal calls
        calls += 1
        return original(self, node)

    monkeypatch.setattr(flow._Walker, "_call", count)
    expression = 'request.args["x"]'
    for _ in range(10):
        expression = f'subprocess.run(["sh", "-c", {expression}])'
    assert "command" in kinds("python", f"def view(request):\n    {expression}")
    assert calls < 40


VULNERABLE = [
    # -- Python
    ("python", "sql", """
        def view(request):
            q = f"SELECT * FROM users WHERE name = '{request.args.get('n')}'"
            cursor.execute(q)
    """),
    ("python", "sql", """
        def view(request):
            sort = request.GET["sort"]
            query = "SELECT * FROM t ORDER BY " + sort
            return db.execute(query)
    """),
    ("python", "sql", """
        def view(request):
            cur.execute("SELECT * FROM t WHERE id = %s" % request.args["id"])
    """),
    ("python", "sql", """
        def view(request):
            cur.execute("SELECT * FROM t WHERE id = {}".format(request.args["id"]))
    """),
    ("python", "command", """
        @app.post("/ping")
        def ping(host: str):
            subprocess.run(f"ping -c 1 {host}", shell=True)
    """),
    ("python", "command", """
        import os
        def view(request):
            os.system("convert " + request.form["file"])
    """),
    ("python", "deserialize", """
        def view(request):
            return pickle.loads(base64.b64decode(request.data))
    """),
    ("python", "path", """
        def view(request):
            name = request.args.get("name")
            path = os.path.join(BASE, name)
            with open(path) as fh:
                return fh.read()
    """),
    ("python", "ssrf", """
        def view(request):
            url = request.json["url"]
            return requests.get(url, timeout=3).text
    """),
    ("python", "redirect", """
        def view(request):
            return redirect(request.args.get("next"))
    """),
    ("python", "template", """
        def view(request):
            return render_template_string("<h1>" + request.args["t"] + "</h1>")
    """),
    ("python", "xss", """
        @app.route("/hi")
        def hi():
            name = request.args.get("name")
            return f"<h1>Hello {name}</h1>"
    """),
    ("python", "code", """
        def view(request):
            return eval(request.args["expr"])
    """),
    ("python", "command", """
        @mcp.tool()
        def grep(pattern: str) -> str:
            return subprocess.check_output(f"grep {pattern} .", shell=True)
    """),
    ("python", "code", """
        def run(client):
            answer = client.chat.completions.create(model="m", messages=[])
            exec(answer.choices[0].message.content)
    """),
    ("python", "nosql", """
        def login(request):
            body = request.get_json()
            return db.users.find_one({"email": body["email"], "password": body["password"]})
    """),
    # -- JavaScript and TypeScript
    ("javascript", "sql", """
        app.get("/u", async (req, res) => {
          const rows = await db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
          res.json(rows);
        });
    """),
    ("javascript", "sql", """
        app.get("/u", async (req, res) => {
          const { id } = req.params;
          let sql = "SELECT * FROM users WHERE id = '";
          sql += id;
          const rows = await pool.query(sql + "'");
          res.json(rows);
        });
    """),
    ("javascript", "command", """
        const { exec } = require("child_process");
        app.post("/x", (req, res) => { exec("ls " + req.body.dir, cb); });
    """),
    ("javascript", "path", """
        app.get("/f", (req, res) => { res.sendFile(path.join(__dirname, "files", req.params.name)); });
    """),
    ("javascript", "path", """
        router.get("/f", async (req, res) => { const d = await fs.promises.readFile("./up/" + req.query.f); res.json(d); });
    """),
    ("javascript", "xss", """
        app.get("/s", (req, res) => { res.send(`<p>Results for ${req.query.q}</p>`); });
    """),
    ("javascript", "xss", """
        const name = location.hash.slice(1);
        document.getElementById("x").innerHTML = "Hi " + name;
    """),
    ("javascript", "nosql", """
        app.post("/login", async (req, res) => {
          const user = await User.findOne({ email: req.body.email, password: req.body.password });
          res.json(user);
        });
    """),
    ("javascript", "redirect", """
        app.get("/go", (req, res) => res.redirect(req.query.to));
    """),
    ("javascript", "proto", """
        app.post("/c", (req, res) => { _.merge(config, req.body); res.end(); });
    """),
    ("typescript", "ssrf", """
        export async function GET(request: Request) {
          const { searchParams } = new URL(request.url);
          const target = searchParams.get("url")!;
          return fetch(target);
        }
    """),
    ("typescript", "sql", """
        class Users {
          @Get("find")
          async find(@Query("name") name: string) {
            return this.prisma.$queryRawUnsafe(`SELECT * FROM u WHERE name = '${name}'`);
          }
        }
    """),
    ("tsx", "xss", """
        export function Page() {
          const params = useSearchParams();
          return <div dangerouslySetInnerHTML={{ __html: params.get("html") }} />;
        }
    """),
    ("typescript", "command", """
        server.tool("run", { cmd: z.string() }, async ({ cmd }) => {
          return execSync(`git log ${cmd}`).toString();
        });
    """),
    # -- Java
    ("java", "sql", """
        class C {
          @GetMapping("/u")
          public String get(@RequestParam String name) throws Exception {
            String q = "SELECT * FROM users WHERE name = '" + name + "'";
            return stmt.executeQuery(q).toString();
          }
        }
    """),
    ("java", "command", """
        class C { void f(HttpServletRequest request) throws Exception {
          String host = request.getParameter("host");
          Runtime.getRuntime().exec("ping " + host);
        } }
    """),
    ("java", "path", """
        class C { byte[] f(HttpServletRequest request) throws Exception {
          return Files.readAllBytes(Paths.get("/data", request.getParameter("f")));
        } }
    """),
    ("java", "redirect", """
        class C { @GetMapping("/go") String go(@RequestParam String url) { return "redirect:" + url; } }
    """),
    # -- Go
    ("go", "sql", """
        package m
        func h(w http.ResponseWriter, r *http.Request) {
            id := r.URL.Query().Get("id")
            q := fmt.Sprintf("SELECT * FROM t WHERE id = '%s'", id)
            rows, err := db.Query(q)
            _ = rows
        }
    """),
    ("go", "command", """
        package m
        func h(c *gin.Context) {
            name := c.Query("name")
            out, _ := exec.Command("sh", "-c", "ls "+name).Output()
            c.String(200, string(out))
        }
    """),
    ("go", "ssrf", """
        package m
        func h(w http.ResponseWriter, r *http.Request) {
            var in struct{ URL string }
            json.NewDecoder(r.Body).Decode(&in)
            http.Get(in.URL)
        }
    """),
    # -- PHP
    ("php", "sql", """<?php
        $id = $_GET['id'];
        $r = mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
    """),
    ("php", "xss", """<?php
        echo "<h1>Hello " . $_GET['name'] . "</h1>";
    """),
    ("php", "command", """<?php
        system("ping " . $_POST['host']);
    """),
    ("php", "redirect", """<?php
        header("Location: " . $_GET['next']);
    """),
    ("php", "code", """<?php
        include($_GET['page'] . ".php");
    """),
    ("php", "deserialize", """<?php
        $x = unserialize($_COOKIE['data']);
    """),
    # -- Ruby
    ("ruby", "sql", """
        class UsersController
          def index
            @users = User.where("name = '#{params[:name]}'")
          end
        end
    """),
    ("ruby", "command", """
        def run
          system("convert #{params[:file]}")
        end
    """),
    ("ruby", "redirect", """
        def go
          redirect_to params[:next]
        end
    """),
    # -- C#
    ("csharp", "sql", """
        class C : Controller {
          [HttpGet] public IActionResult Find(string name) {
            var cmd = new SqlCommand("SELECT * FROM u WHERE name = '" + name + "'", conn);
            return Ok(cmd.ExecuteReader());
          }
        }
    """),
    ("csharp", "path", """
        class C : Controller {
          [HttpGet("dl")] public IActionResult Dl([FromQuery] string file) {
            return Ok(System.IO.File.ReadAllText(Path.Combine(root, file)));
          }
        }
    """),
]

VULNERABLE += [  # everyday spellings
    ("python", "ssrf", 'def view(request):\n    requests.post(url=request.json["hook"], json={"a": 1})\n'),
    ("python", "ssrf", 'def view(request):\n    httpx.request("GET", request.args["url"])\n'),
    ("python", "ssrf", 'async def view(request):\n    await session.request("GET", request.args["url"])\n'),
    ("python", "command", 'def view(request):\n    subprocess.Popen(["bash", "-c", "ping " + request.args["h"]])\n'),
    ("python", "command", 'def view(request):\n    subprocess.run(["/bin/sh", "-ec", f"ping {request.args[\'h\']}"], check=True)\n'),
    ("javascript", "command", "app.get('/p', (req, res) => { spawn('sh', ['-c', 'ping ' + req.query.h]) })\n"),
    ("python", "command", 'def view(request):\n    subprocess.run(["cmd", "/c", "ping", request.args["h"]], env={"A": "b"})\n'),
    ("python", "command", 'async def view(request):\n    await asyncio.create_subprocess_exec("sh", "-c", request.args["h"])\n'),
    *(("python", "command", f'def view(request):\n    x = "ls " + request.args["h"]\n    subprocess.{call}\n') for call in (
        'run(("sh", "-c", x))', 'check_output(("bash", "-c", "cat " + x), text=True)', 'run(["bash", "-lc"] + [x])',
        'run(["bash", "-c", x] + extra)', 'run(["docker", "exec", "c"] + ["sh", "-c", x])', 'Popen(args=("sh", "-c", x))',
        'run(["bash", "-c", x] if posix else ["cmd", "/c", "dir"])', 'run(["ping"] if a else ["cmd", "/c", "dir", x])',
        'run((["sh", "-c", x]))', 'run(["ionice", "-c", "3", "bash", "-c", x])', 'run(["bash", "-o", "pipefail", "-c", x])',
        'run(["docker", "run", "-c", "512", "img", "sh", "-c", x])', 'run(["/usr/local/bin/bash", "-e", "-c", x])',
        'run(["powershell", "-NoProfile", "-Command", "Get-Item", x])', 'run(["cmd.exe", "/s", "/c", x])', 'run(["sh", *["-c", x]])',
        'run(["bash", "-c", *x])', 'run([*pre, "sh", "-c", x], env={"A": "b"})',
    )),
    ("python", "command", 'async def view(request):\n    await asyncio.create_subprocess_exec(*["sh", "-c", request.args["h"]])\n'),
    *(("typescript", "command", f"app.get('/p', (req, res) => {{ const x = 'ls ' + req.query.h; {call} }})\n") for call in (
        "spawn('sh', ['-c'].concat(x))", "spawn('sh', ['-c', x].concat(extra))", "spawn('sh', ['-c', x] as string[])",
        "execFile('/bin/bash', ['--norc', '-c', x], { cwd: '/' })", "spawn('sh', [...['-c', x]])", "spawn('cmd', ['/c', 'echo', x])",
    )),
    ("python", "ssrf", 'def view(request):\n    http = httplib2.Http()\n    http.request(request.args["url"], "GET")\n'),
    ("go", "xss", 'package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
                  '\tfmt.Fprintf(w, "<h1>Hello %s</h1>", r.FormValue("name"))\n}\n'),
    ("php", "xss", "<h1><?= $_GET['name'] ?></h1>\n"),
    ("php", "xss", "<?php $n = $_GET['name']; ?>\n<h1><?= $n ?></h1>\n"),
    ("ruby", "command", "def ping\n  `ping -c 1 #{params[:host]}`\nend\n"),
    ("ruby", "command", "def ping\n  out = %x(ping -c 1 #{params[:host]} -W 2)\nend\n"),
    ("csharp", "sql", 'class C : Controller {\n  [HttpGet]\n  public async Task<IActionResult> Find(string name) {\n'
                      '    var r = await _db.QueryAsync<User>($"SELECT * FROM users WHERE name = \'{name}\'");\n    return Ok(r);\n  }\n}\n'),
    ("csharp", "sql", 'class C : Controller {\n  [HttpGet]\n  public IActionResult Find(string name) {\n'
                      '    return Ok(_db.Query<Dictionary<string, List<App.User>>>("SELECT * FROM users WHERE name = \'" + name + "\'"));\n  }\n}\n'),
]

SAFE = [
    *(("python", f'def view(request):\n    {call}\n') for call in (
        'requests.get("https://api.example.org/v1", params={"q": request.args["city"]}, timeout=5)',
        'requests.post("https://api.example.org/v1", json=request.json, headers={"X-A": request.args["a"]})',
        'httpx.post(API, data=request.form)', 'requests.request("GET", "https://api.example.org", params=request.args)',
        'session.request(request.args["method"], "https://api.example.org/v1")',
        """subprocess.run(["sh", "-c", 'mail -s "$S" ops@corp.io'], env={"S": request.form["s"]}, input=request.data)""",
        """subprocess.run(("sh", "-c", 'ping "$1"', "_") + (request.args["h"],))""",
        """subprocess.run(["bash", "-c", "ls"] if posix else ["ping", request.args["h"]])""",
        """subprocess.run(["bash", "-o", "pipefail", "-c", 'cat "$1"', "_", request.args["h"]], cwd=request.args["d"])""",
        """asyncio.create_subprocess_exec("sh", "-c", SCRIPT, "_", request.args["h"], env=dict(request.args))""",
        """subprocess.run(["sh", "-c", 'ping "$1"', "_", request.args["h"]])""", """subprocess.run(["sh", "-c", SCRIPT, "_", request.args["h"]])""",
        'subprocess.run(["ping", "-c", request.args["n"]])',
    )),
    ("javascript", "app.get('/p', (req, res) => { spawn('ping', ['-c', '1', req.query.h]) })\n"),
    ("javascript", "app.get('/p', (req, res) => { spawn('sh', ['-c', 'mail \"$S\"'], {env: {S: req.query.s}}) })\n"),
    ("go", 'package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
           '\tfmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(r.FormValue("name")))\n\tfmt.Fprintf(w, "ok %s", r.FormValue("name"))\n}\n'),
    ("php", "<h1><?= htmlspecialchars($_GET['name']) ?></h1>\n<?php $n = $_GET['name']; $n; ?>\n"),
    ("csharp", 'class C : Controller {\n  [HttpGet]\n  public async Task<IActionResult> Find(string name) {\n'
               '    return Ok(await _db.QueryAsync<User>("SELECT * FROM users WHERE name = @name", new { name }));\n  }\n}\n'),
    ("python", """
        def view(request):
            cursor.execute("SELECT * FROM users WHERE name = %s", (request.args["n"],))
    """),
    ("python", """
        def view(request):
            uid = int(request.args["id"])
            cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
    """),
    ("python", """
        def view(request):
            subprocess.run(["ping", "-c", "1", request.args["host"]])
    """),
    ("python", """
        def view(request):
            subprocess.run("ping " + shlex.quote(request.args["host"]), shell=True)
    """),
    ("python", """
        def view(request):
            return send_file(os.path.join(BASE, secure_filename(request.args["f"])))
    """),
    ("python", """
        def view(request):
            return requests.get(f"https://api.example.com/users/{request.args['id']}")
    """),
    ("python", """
        @app.get("/item/{item_id}")
        def item(item_id: int, db: Session = Depends(get_db)):
            return db.execute(f"SELECT * FROM items WHERE id = {item_id}")
    """),
    ("python", """
        def view(request):
            sort = request.args["sort"]
            if sort not in ("name", "age"):
                abort(400)
            db.execute("SELECT * FROM t ORDER BY " + sort)
    """),
    ("python", """
        def view(request):
            user = User.query.filter_by(id=request.args["id"]).first()
            return open(user.avatar_path).read()
    """),
    ("python", """
        def view(request):
            yaml.load(request.data, Loader=yaml.SafeLoader)
            executor.execute(request.args["job"])
    """),
    ("javascript", """
        app.get("/u", async (req, res) => {
          const rows = await db.query("SELECT * FROM users WHERE id = $1", [req.query.id]);
          res.json(rows);
        });
    """),
    ("javascript", """
        app.get("/u", async (req, res) => {
          const rows = await sql`SELECT * FROM users WHERE id = ${req.query.id}`;
          const m = /a(b)/.exec(req.query.id);
          res.json(rows);
        });
    """),
    ("javascript", """
        app.get("/s", (req, res) => { res.send(`<p>${escapeHtml(req.query.q)}</p>`); });
    """),
    ("javascript", """
        el.textContent = location.hash;
        const id = parseInt(req.query.id, 10);
        pool.query(`SELECT * FROM t WHERE id = ${id}`);
    """),
    ("javascript", """
        app.get("/go", (req, res) => res.redirect("/login?next=" + encodeURIComponent(req.query.to)));
        app.get("/item", (req, res) => res.redirect(`/items/${req.params.id}`));
    """),
    ("javascript", """
        app.post("/login", async (req, res) => {
          const user = await User.findOne({ email: String(req.body.email) });
          const hit = list.find((x) => x.id === req.body.id);
          res.json(user);
        });
    """),
    ("javascript", """
        app.get("/p", async (req, res) => { const r = await fetch(`${API_BASE}/v1/${req.params.id}`); res.json(r); });
    """),
    ("java", """
        class C {
          @GetMapping("/u/{id}")
          public User get(@PathVariable Long id, @RequestParam String name) throws Exception {
            PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
            ps.setString(1, name);
            jdbcTemplate.queryForObject("SELECT * FROM u WHERE id = " + id, mapper);
            return repo.findByName(name);
          }
        }
    """),
    ("go", """
        package m
        func h(w http.ResponseWriter, r *http.Request) {
            id := r.URL.Query().Get("id")
            db.Query("SELECT * FROM t WHERE id = $1", id)
            db.QueryRowContext(r.Context(), "SELECT 1 WHERE id = $1", id)
            n, _ := strconv.Atoi(id)
            db.Exec(fmt.Sprintf("DELETE FROM t WHERE id = %d", n))
            exec.Command("ls", "-l", id).Run()
        }
    """),
    ("php", """<?php
        $id = (int) $_GET['id'];
        mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
        echo htmlspecialchars($_GET['name']);
        $s = $pdo->prepare("SELECT * FROM t WHERE a = ?");
        $s->execute([$_GET['a']]);
        header("Location: /users/" . $_GET['id']);
    """),
    ("ruby", """
        def index
          @users = User.where(name: params[:name])
          @more = User.where("name = ?", params[:name])
          system("convert", params[:file])
          redirect_to user_path(params[:id])
        end
    """),
    ("csharp", """
        class C : Controller {
          [HttpGet] public IActionResult Find(string name, int id) {
            var cmd = new SqlCommand("SELECT * FROM u WHERE name = @n", conn);
            cmd.Parameters.AddWithValue("@n", name);
            db.Users.FromSqlInterpolated($"SELECT * FROM u WHERE name = {name}");
            var c2 = new SqlCommand("SELECT * FROM u WHERE id = " + id, conn);
            return Ok();
          }
        }
    """),
]


@pytest.mark.parametrize(("lang", "kind", "code"), VULNERABLE, ids=[f"{v[0]}-{v[1]}-{i}" for i, v in enumerate(VULNERABLE)])
def test_finds_the_flow(lang, kind, code):
    assert kind in kinds(lang, code)


@pytest.mark.parametrize(("lang", "code"), SAFE, ids=[f"{s[0]}-{i}" for i, s in enumerate(SAFE)])
def test_quiet_on_safe_code(lang, code):
    assert kinds(lang, code) == []


def test_follows_a_value_into_another_file():
    found = flows(
        ("api/orders.py", "python", """
            from services import order_service
            @app.get("/orders")
            def list_orders(status: str):
                return order_service.search_orders(status)
        """),
        ("services/order_service.py", "python", """
            def search_orders(status):
                return run_query("SELECT * FROM orders WHERE status = '" + status + "'")

            def run_query(sql):
                return conn.execute(sql)
        """),
    )
    assert [f.rule for f in found] == ["flow-sql"]
    hit = found[0]
    assert (hit.file, hit.line, hit.confidence) == ("services/order_service.py", 6, "medium")
    assert hit.trace[0].file == "api/orders.py"
    assert {s.file for s in hit.trace} == {"api/orders.py", "services/order_service.py"}


def test_class_service_is_resolved_by_its_name():
    found = flows(
        ("src/user.controller.ts", "typescript", """
            class UserController {
              @Get()
              async one(@Param("id") id: string) { return this.userService.find(id); }
            }
        """),
        ("src/user.service.ts", "typescript", """
            class UserService {
              find(id: string) { return this.db.query("SELECT * FROM users WHERE id = '" + id + "'"); }
            }
        """),
    )
    assert [(f.rule, f.file) for f in found] == [("flow-sql", "src/user.service.ts")]


def test_a_checked_value_is_reported_with_low_confidence():
    found = flows(("a.py", "python", """
        def view(request):
            name = request.args["f"]
            path = os.path.realpath(os.path.join(BASE, name))
            if not path.startswith(BASE):
                abort(403)
            return open(path).read()
    """))
    assert [(f.rule, f.confidence) for f in found] == [("flow-path", "low")]


def test_trace_explains_the_route():
    found = flows(("a.py", "python", """
        def view(request):
            name = request.args["n"]
            query = "SELECT * FROM t WHERE n = '" + name + "'"
            cursor.execute(query)
    """))
    notes = [(s.line, s.note) for s in found[0].trace]
    assert notes[0][0] == 3 and "request parameter" in notes[0][1]
    assert notes[-1] == (5, "reaches `cursor.execute`")
    assert found[0].severity == "high" and found[0].cwe == "CWE-89"


def test_deep_nesting_does_not_crash():
    chain = " + ".join(["x"] * 3000)
    assert kinds("python", f"def f(request):\n    return {chain}\n") == []
