"""Values from outside are followed into dangerous calls, and nothing else is reported."""

import textwrap
import unittest

from ombh.code.flows import analyse, find_flows, find_weak_random, merge
from ombh.code.text import strip_comments

BAD = [
    ("python", "sql", "q = request.args.get('q')\ndb.execute(\"SELECT * FROM t WHERE n = '\" + q + \"'\")"),
    ("python", "sql", "def show():\n    name = request.form['name']\n    sql = f\"SELECT * FROM t WHERE n = '{name}'\"\n    cur.execute(sql)"),
    ("python", "command", "import subprocess\nhost = request.args['h']\nsubprocess.run('ping ' + host, shell=True)"),
    ("python", "command", "args = []\nargs.append('sh')\nargs.append('-c')\nargs.append(f\"echo {request.args['x']}\")\nsubprocess.run(args)"),
    ("python", "path", "name = request.args['f']\nif not name:\n    name = ''\nopen('/srv/' + name)"),
    ("python", "template", "render_template_string(request.args['t'])"),
    ("python", "code", "reply = client.chat.completions.create(messages=m)\neval(reply.choices[0].message.content)"),
    ("python", "deserialize", "pickle.loads(request.data)"),
    ("python", "redirect", "return redirect(request.args['next'])"),
    ("python", "sql", "@app.get('/u/<name>')\ndef user(name):\n    return db.execute('SELECT * FROM u WHERE n = ' + name)"),
    ("python", "sql", "def find(name):\n    return db.execute('SELECT * FROM u WHERE n = ' + name)\n\ndef view():\n    return find(request.args['n'])"),
    ("python", "path", "def clean(v):\n    return v.strip()\n\ndef view():\n    return open(clean(request.args['n']))"),
    ("python", "code", "conf = {}\nconf['a'] = 'x'\nconf['b'] = request.args['b']\neval(conf['b'])"),
    ("javascript", "sql", "const express = require('express')\napp.get('/', (req, res) => {\n  db.query(`SELECT * FROM t WHERE id = ${req.query.id}`)\n})"),
    ("javascript", "command", "const { exec } = require('child_process')\nfunction ping(req, res) {\n  const h = req.body.host\n  exec('ping ' + h)\n}"),
    ("javascript", "nosql", "const m = require('mongoose')\nUser.findOne({ name: req.body.name, pass: req.body.pass })"),
    ("javascript", "ssrf", "const axios = require('axios')\nasync function f(req, res) { const r = await axios.get(req.query.url) }"),
    ("javascript", "pollution", "const _ = require('lodash')\n_.merge(config, req.body)"),
    ("javascript", "mass", "const x = require('x')\nconst u = await User.create(req.body)"),
    ("javascript", "path", "const fs = require('fs')\nfs.readFile('./files/' + req.params.name, cb)"),
    ("php", "sql", "<?php\n$id = $_GET['id'];\n$r = mysqli_query($c, \"SELECT * FROM u WHERE id = $id\");"),
    ("php", "xss", "<?php echo 'Hello ' . $_GET['name']; ?>"),
    ("php", "path", "<?php include($_GET['page'] . '.php'); ?>"),
    ("php", "command", "<?php\n$t = $_REQUEST['ip'];\n$o = shell_exec('ping ' . $t);"),
    ("php", "deserialize", "<?php $x = unserialize($_COOKIE['cart']);"),
    ("java", "sql", "public void doGet(HttpServletRequest request, HttpServletResponse response) {\n  String id = request.getParameter(\"id\");\n  if (id == null) id = \"\";\n  stmt.executeQuery(\"SELECT * FROM t WHERE id=\" + id);\n}"),
    ("java", "xss", "public void doGet(HttpServletRequest request, HttpServletResponse response) {\n  String n = request.getParameter(\"n\");\n  response.getWriter()\n    .println(\"Hi \" + n);\n}"),
    ("java", "path", "@GetMapping(\"/f\")\npublic byte[] file(@RequestParam String name) {\n  return Files.readAllBytes(Paths.get(\"/srv/\" + name));\n}"),
    ("java", "command", "public void doGet(HttpServletRequest request) {\n  List<String> a = new ArrayList<String>();\n  a.add(\"sh\");\n  a.add(\"echo \" + request.getParameter(\"x\"));\n  ProcessBuilder pb = new ProcessBuilder(a);\n}"),
    ("go", "sql", "func h(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\tdb.Query(\"SELECT * FROM t WHERE id = \" + id)\n}"),
    ("go", "command", "func h(w http.ResponseWriter, r *http.Request) {\n\texec.Command(\"sh\", \"-c\", \"ping \"+r.FormValue(\"h\"))\n}"),
    ("ruby", "sql", "def show\n  User.where(\"name = '#{params[:name]}'\")\nend"),
    ("ruby", "command", "def ping\n  system(\"ping #{params[:host]}\")\nend"),
    ("csharp", "sql", "public IActionResult Get(string id) {\n  var q = Request.Query[\"id\"];\n  var c = new SqlCommand(\"SELECT * FROM t WHERE id = \" + q, conn);\n}"),
    ("csharp", "path", "public IActionResult Get([FromQuery] string name) {\n  return Ok(System.IO.File.ReadAllText(\"/srv/\" + name));\n}"),
    ("python", "sql", "@app.get('/u/<name>')\ndef user(name):\n    def note(x):\n        return 1\n    return db.execute('SELECT * FROM u WHERE n = ' + name)"),
    ("python", "path", "name = request.args['f']\nif name in BLOCKED:\n    abort(400)\nopen('/srv/' + name)"),
    ("python", "session", "session[request.args['k']] = 1"),
    ("javascript", "sql", "const db = require('db')\nclass Users {\n  find(name) {\n    return db.query(`SELECT * FROM u WHERE n = '${name}'`)\n  }\n}\nfunction show(req, res) {\n  users.findUser(req.query.name)\n}\nusers.findUser = (n) => {\n  return db.query(`SELECT * FROM u WHERE n = '${n}'`)\n}"),
    ("java", "sql", "public void doGet(HttpServletRequest request) {\n  String v = request.getParameter(\"v\");\n  String q;\n  if (v.length() > 3) q = v;\n  else q = \"x\";\n  s.executeQuery(\"SELECT \" + q);\n}"),
]
GOOD = [
    ("python", "db.execute('SELECT * FROM t WHERE n = ?', (request.args['q'],))"),
    ("python", "n = int(request.args['n'])\ndb.execute(f'SELECT * FROM t LIMIT {n}')"),
    ("python", "import subprocess\nsubprocess.run(['ping', request.args['h']])"),
    ("python", "name = secure_filename(request.args['f'])\nopen('/srv/' + name)"),
    ("python", "col = request.args['sort']\nif col not in ALLOWED:\n    abort(400)\ndb.execute(f'SELECT * FROM t ORDER BY {col}')"),
    ("python", "col = request.args['sort']\nif col in ALLOWED:\n    db.execute(f'SELECT * FROM t ORDER BY {col}')"),
    ("python", "q = request.args['q']\nq = 'fixed'\ndb.execute('SELECT ' + q)"),
    ("python", "def pick(v):\n    return TABLE[0]\n\ndef view():\n    db.execute('SELECT * FROM ' + pick(request.args['n']))"),
    ("python", "conf = {}\nconf['a'] = 'x'\nconf['b'] = request.args['b']\neval(conf['a'])"),
    ("python", "@app.get('/u/<int:n>')\ndef user(n: int):\n    return db.execute('SELECT * FROM u WHERE n = ' + str(n))"),
    ("python", "log.info('SELECT %s', request.args['q'])"),
    ("python", "# eval(request.args['x'])\nprint(1)"),
    ("javascript", "const db = require('db')\ndb.query('SELECT * FROM t WHERE id = $1', [req.query.id])"),
    ("javascript", "const x = require('x')\nres.redirect('/users/' + req.params.id)"),
    ("javascript", "const x = require('x')\nconst id = parseInt(req.query.id, 10)\ndb.query(`SELECT * FROM t WHERE id = ${id}`)"),
    ("javascript", "const x = require('x')\nconst m = /a(b)/.exec(req.query.id)"),
    ("python", "name = request.args['f']\nif '..' in name or '/' in name:\n    log.warning('bad name')\n    abort(400)\nopen('/srv/' + name)"),
    ("python", "url = urlparse(request.args['u'])\nif url.netloc not in HOSTS:\n    raise ValueError(url)\nrequests.get(url.geturl())"),
    ("javascript", "const { Basket } = require('./models')\nconst b = await Basket.findOne({ where: { id: req.params.id, user: req.user.id } })"),
    ("javascript", "const x = require('x')\nconst item = await Item.findOne({ _id: req.params.id })"),
    ("java", "public void doGet(HttpServletRequest request, HttpServletResponse response) {\n  String n = HtmlUtils.htmlEscape(request.getParameter(\"n\"));\n  response.getWriter().print(n);\n}"),
    ("php", "<?php echo htmlspecialchars($_GET['name']); ?>"),
    ("php", "<?php\n$s = $db->prepare('SELECT * FROM u WHERE id = ?');\n$s->execute([$_GET['id']]);"),
    ("php", "<?php\n$t = escapeshellarg($_GET['ip']);\nshell_exec('ping ' . $t);"),
    ("java", "public void doGet(HttpServletRequest request) {\n  PreparedStatement p = c.prepareStatement(\"SELECT * FROM t WHERE id = ?\");\n  p.setString(1, request.getParameter(\"id\"));\n  p.executeQuery();\n}"),
    ("java", "public void doGet(HttpServletRequest request) {\n  int id = Integer.parseInt(request.getParameter(\"id\"));\n  s.executeQuery(\"SELECT * FROM t WHERE id=\" + id);\n}"),
    ("java", "public void doGet(HttpServletRequest request, HttpServletResponse response) {\n  response.getWriter().println(ESAPI.encoder().encodeForHTML(request.getParameter(\"n\")));\n}"),
    ("go", "func h(w http.ResponseWriter, r *http.Request) {\n\tdb.Query(\"SELECT * FROM t WHERE id = $1\", r.FormValue(\"id\"))\n}"),
    ("ruby", "def show\n  User.where(name: params[:name])\nend"),
    ("csharp", "public IActionResult Get(string id) {\n  if (Url.IsLocalUrl(id)) { }\n  var c = new SqlCommand(\"SELECT * FROM t WHERE id = @id\", conn);\n}"),
]


class FlowTests(unittest.TestCase):
    def kinds(self, language, code):
        return {f.kind for f in find_flows(strip_comments(textwrap.dedent(code), language), language)}

    def test_dangerous_code_is_found(self):
        for language, kind, code in BAD:
            with self.subTest(language=language, code=code):
                self.assertIn(kind, self.kinds(language, code))

    def test_correct_code_is_quiet(self):
        for language, code in GOOD:
            with self.subTest(language=language, code=code):
                self.assertEqual(self.kinds(language, code), set())

    def test_weak_random_numbers_in_secrets(self):
        bad = [
            ("python", "def login():\n    value = str(random.random())[2:]\n    resp.set_cookie('remember', value)"),
            ("python", "def make_reset_token(user):\n    letters = [random.choice(ABC) for _ in range(20)]\n    return ''.join(letters)"),
            ("javascript", "function make() {\n  const n = Math.random().toString(36)\n  const token = n.slice(2)\n}"),
            ("java", "public void a() {\n  Random numbers = new java.util.Random();\n  byte[] raw = new byte[16];\n  numbers.nextBytes(raw);\n  Cookie c = new Cookie(\"rememberMe\", encode(raw));\n}"),
        ]
        for language, code in bad:
            with self.subTest(code=code):
                self.assertTrue(find_weak_random(code, language))
        for language, code in (("python", "def shake():\n    offset = random.random()\n    move(offset)\n    token = secrets.token_hex()"), ("java", "public void a() {\n  SecureRandom r = new SecureRandom();\n  String token = encode(r.nextLong());\n}")):
            with self.subTest(code=code):
                self.assertEqual(find_weak_random(code, language), [])

    def test_functions_of_other_files_are_known(self):
        helper = "def run_report(name):\n    return db.execute('SELECT * FROM r WHERE n = ' + name)\n\ndef read_input():\n    return request.args['x']\n"
        page = "def view():\n    return run_report(read_input())\n"
        self.assertEqual(find_flows(page, "python"), [])
        shared = merge([analyse(helper, "python")[1], analyse(page, "python")[1]])
        flows = find_flows(page, "python", shared)
        self.assertEqual([(f.kind, f.line, f.through) for f in flows], [("sql", 2, "run_report")])

    def test_a_function_header_over_several_lines(self):
        java = """
        public class A {
            interface B {
                String name(String x);
            }
            @Override
            public void doPost(HttpServletRequest request, HttpServletResponse response)
                    throws ServletException, IOException {
                String bar = new Helper().keep(request.getParameter("x"));
                statement.executeQuery("SELECT * FROM t WHERE n='" + bar + "'");
            }
            private class Helper {
                public String keep(String value)
                        throws ServletException {
                    String copy = value;
                    return copy;
                }
            }
        }
        """
        self.assertEqual(self.kinds("java", java), {"sql"})
        self.assertEqual(self.kinds("java", java.replace("String copy = value;", 'String copy = "fixed";')), set())
        csharp = """
        public class A {
            public IActionResult Show<T>(string id)
                where T : class
            {
                var c = new SqlCommand("SELECT * FROM t WHERE id=" + Request.Query["id"], db);
                return View();
            }
        }
        """
        self.assertEqual(self.kinds("csharp", csharp), {"sql"})

    def test_different_functions_with_one_name_are_not_mixed(self):
        one, two = "def lookup(x):\n    return x\n", "def lookup(x):\n    return 1\n"
        self.assertNotIn(("lookup", 1), merge([analyse(one, "python")[1], analyse(two, "python")[1]]))


if __name__ == "__main__":
    unittest.main()
