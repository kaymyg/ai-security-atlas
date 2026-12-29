"""The Python analyser: what it follows, what it leaves alone, and how it fails safely."""

import time

import pytest

from atlas_scan.scanners import pyflow
from conftest import ids


def rules(code):
    hits, _ = pyflow.analyse(code)
    return [h.rule_id for h in hits]


# ------------------------------------------------------------ following values

@pytest.mark.parametrize("code, rule", [
    ('def f(db, x):\n    q = f"SELECT {x} FROM t"\n    db.execute(q)\n', "VIBE013"),
    ('def f(db, x):\n    q = "SELECT * FROM t"\n    q += " WHERE a = " + x\n    db.execute(q)\n', "VIBE013"),
    ('def f(db, x):\n    q = "SELECT 1"\n    if x:\n        q = "SELECT * FROM " + x\n    db.execute(q)\n', "VIBE013"),
    ('def f(db, xs):\n    q = "SELECT 1 "\n    for x in xs:\n        db.execute(q)\n        q += f"UNION SELECT {x} "\n',
     "VIBE013"),
    ('def f(db, x):\n    try:\n        q = f"DELETE FROM {x}"\n    except E:\n        q = "SELECT 1"\n    db.execute(q)\n',
     "VIBE013"),
    ('from os import system as run\ndef f(x):\n    run("ls " + x)\n', "VIBE012"),
    ('import pickle as p\ndef f(x):\n    return p.loads(x)\n', "VIBE014"),
    ('from yaml import load\ndef f(x):\n    return load(x)\n', "VIBE015"),
    ('from flask import request as r\nfrom flask import request\ndef f():\n    n = request.form["n"].strip()\n'
     '    return open("/d/" + n)\n', "VIBE018"),
    ('def f(request):\n    a, b = request.GET["a"], 1\n    return open(a)\n', "VIBE018"),
    ('def f(llm, q):\n    out = llm.invoke(q)\n    exec(extract_code(out.content))\n', "VIBE001"),
    ('import httpx\nasync def f(request):\n    async with httpx.AsyncClient() as c:\n'
     '        await c.get(request.query_params["u"])\n', "VIBE019"),
    ('@app.post("/run")\nasync def f(cmd: str):\n    import os\n    os.system(cmd)\n', "VIBE012"),
    ('app.run("0.0.0.0", 5000, debug=True)\n', "VIBE017"),
])
def test_follows(code, rule):
    assert rule in rules(code)


@pytest.mark.parametrize("code", [
    # overwritten with something harmless
    'def f(db, x):\n    q = f"SELECT {x} FROM t"\n    q = "SELECT 1"\n    db.execute(q)\n',
    # f-string with nothing in it, and a number format
    'def f(db, n):\n    db.execute(f"SELECT 1")\n    db.execute(f"SELECT * FROM t LIMIT {n:d}")\n',
    # allow-list checks, both ways round
    'def f(db, c):\n    if c in ("a", "b"):\n        db.execute(f"SELECT {c} FROM t")\n',
    'def f(db, c):\n    if c not in COLS:\n        return\n    db.execute(f"SELECT {c} FROM t")\n',
    # lookup in a constant table
    'TABLES = {"a": "alpha"}\ndef f(db, k):\n    db.execute(f"SELECT * FROM {TABLES[k]}")\n',
    # names that only look dangerous
    'class A:\n    def eval(self, x): ...\n    def run(self): self.eval(1)\n',
    'def f(suite, result):\n    suite.run(result, debug=True)\n',
    'import asyncio\nasyncio.run(main(), debug=True)\n',
    'from ruamel.yaml import YAML\nyaml = YAML()\ndata = yaml.load(open("x"))\n',
    # an integer route parameter
    '@app.get("/u/{uid}")\ndef f(db, uid: int):\n    db.execute(f"SELECT * FROM u WHERE id = {uid}")\n',
])
def test_leaves_alone(code):
    assert rules(code) == []


def test_checking_one_branch_does_not_clear_the_other():
    code = ('def f(db, c):\n    if c in ("a", "b"):\n        pass\n    db.execute(f"SELECT {c} FROM t")\n')
    assert rules(code) == ["VIBE013"]


def test_cleaning_is_specific_to_the_use():
    code = 'import shlex\ndef f(db, x):\n    x = shlex.quote(x)\n    db.execute("SELECT * FROM t WHERE a = " + x)\n'
    assert rules(code) == ["VIBE013"]


# ------------------------------------------------------------ reporting

def test_message_says_where_the_value_came_from(scan):
    [f] = scan({"a.py": 'from flask import request\ndef f():\n    p = request.args["p"]\n\n    return open(p)\n'})
    assert (f.rule.id, f.line) == ("VIBE018", 5)
    assert f.message == "Data from the web request (line 3) is used as a file path"
    assert f.to_dict()["extra"] == {"source_line": 3}


def test_ignore_comment_still_works(scan):
    code = 'def f(db, x):\n    q = f"SELECT {x} FROM t"\n    db.execute(q)  # atlas: ignore[VIBE013]\n'
    assert scan({"a.py": code}) == []


def test_docstrings_are_not_code(scan):
    code = '"""Usage::\n\n    @csrf_exempt\n    yaml.load(x)\n    requests.get(u, verify=False)\n"""\n'
    assert scan({"a.py": code}) == []


# ------------------------------------------------------------ failing safely

def test_unparseable_python_falls_back_to_patterns(scan):
    py2 = 'print "hello"\ncur.execute("SELECT * FROM t WHERE id=%s" % uid)\n'
    assert pyflow.analyse(py2) is None
    assert "VIBE013" in ids(scan({"old.py": py2}))


def test_scanned_code_never_runs(scan, tmp_path):
    marker = tmp_path / "ran"
    scan({"a.py": f"open({str(marker)!r}, 'w').write('x')\n"})
    assert not marker.exists()


def test_extreme_input_is_handled(scan):
    assert scan({"deep.py": "x = " + "(" * 5000 + ")" * 5000 + "\n", "null.py": "x = 1\n"}) == []
    pyflow.analyse("x = " + " + ".join(["a"] * 20000))  # must not raise


def test_deeply_nested_loops_stay_fast():
    code = "def f(db, a):\n    q = ''\n"
    for i in range(18):
        code += "    " * (i + 1) + f"for x{i} in a:\n"
    code += "    " * 19 + "q += a\n"
    start = time.perf_counter()
    pyflow.analyse(code)
    assert time.perf_counter() - start < 2


def test_long_method_chains_stay_fast():
    # Each link must be looked at once: visiting it twice doubles the time per link.
    code = "x = text" + ".replace('a', 'b')" * 200 + "\n"
    start = time.perf_counter()
    pyflow.analyse(code)
    assert time.perf_counter() - start < 2


def test_every_rule_taken_over_from_the_patterns_exists():
    from atlas_scan.scanners.code import _BY_ID
    assert pyflow.RULE_IDS <= set(_BY_ID)
