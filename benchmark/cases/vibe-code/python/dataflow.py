# Values that travel through variables before they're used. Several cases are
# simplified from patterns met while scanning real open source projects.
import os
import pickle
import shlex
import subprocess
from pathlib import Path

import requests
import yaml
from flask import Flask, abort, request, send_file
from psycopg2 import sql

app = Flask(__name__)
ALLOWED = {"name", "created"}


def sql_in_steps(db, cursor, uid, status, ids, quote_name, table, fields):
    query = "SELECT * FROM orders WHERE 1=1"
    if status:
        query += " AND status = ?"
    db.execute(query, (status,))  # safe[VIBE013] every piece is constant
    query += f" AND user_id = {uid}"
    db.execute(query)  # expect[VIBE013] one appended piece isn't
    marks = ",".join("?" * len(ids))
    db.execute(f"SELECT * FROM t WHERE id IN ({marks})", ids)  # safe[VIBE013] only question marks are inserted
    db.execute(f"SELECT * FROM t WHERE id = {int(uid)}")  # safe[VIBE013] a number can't carry SQL
    db.execute(f"SELECT * FROM {quote_name(table)}")  # safe[VIBE013] quoted identifier
    cursor.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))  # safe[VIBE013] psycopg composition
    for name in ("users", "orders"):
        db.execute(f"DELETE FROM {name}")  # safe[VIBE013] loops over constants
    clauses = []
    for field in fields:
        clauses.append(f"{field} = 1")
    db.execute("SELECT * FROM t WHERE " + " AND ".join(clauses))  # expect[VIBE013] column names from outside


def checked_first(db, column):
    if column not in ALLOWED:
        raise ValueError(column)
    db.execute(f"SELECT * FROM t ORDER BY {column}")  # safe[VIBE013] checked against an allow-list


def not_sql(sandbox, name):
    sandbox.execute(f"build {name}")  # safe[VIBE013] a method called execute, but not SQL


def shell_in_steps(name, host):
    command = f"ping -c 1 {host}"
    subprocess.run(command, shell=True)  # expect[VIBE011]
    subprocess.run(["bash", "-c", command])  # expect[VIBE011] the same thing without shell=True
    subprocess.run("git describe --tags", shell=True)  # safe[VIBE011] constant command
    os.system("ls " + shlex.quote(name))  # safe[VIBE012] quoted for the shell


@app.get("/files/<path:name>")
def download(name):
    return send_file("uploads/" + name)  # expect[VIBE018] route parameter


@app.get("/safe-files")
def safe_download():
    base = Path("/srv/files")
    target = (base / request.args["f"]).resolve()
    if not target.is_relative_to(base):
        abort(404)
    return target.read_text()  # safe[VIBE018] stays inside the folder


@app.get("/preview")
def preview():
    url = request.args.get("url")
    page = requests.get(url, timeout=5)  # expect[VIBE019]
    user = request.args.get("user")
    profile = requests.get(f"https://api.example.com/users/{user}", timeout=5)  # safe[VIBE019] host is fixed
    return page.text + profile.text


def model_output_in_steps(client, messages):
    reply = client.chat.completions.create(model="m", messages=messages)
    answer = reply.choices[0].message.content
    code = answer.strip()
    exec(code)  # expect[VIBE001]
    subprocess.run(["python", "-c", code])  # expect[VIBE003] model output handed to an interpreter
    subprocess.run(["echo", answer])  # safe[VIBE003] just an argument, not a command


class Script:
    def eval(self, source, keys):  # safe[VIBE010] a method that happens to be named eval
        """Never write yaml.load(x) or verify=False.

        shell=True  safe[VIBE011] documentation, not code
        """
        return pickle.loads(pickle.dumps(source))  # safe[VIBE014] reads back its own output


def settings(install, stream, session, url):
    install(url, skip_verify=False)  # safe[VIBE016] a different option; False means "do verify"
    session.get(url, verify=False)  # expect[VIBE016]
    return yaml.load(stream, yaml.SafeLoader)  # safe[VIBE015] loader passed by position
