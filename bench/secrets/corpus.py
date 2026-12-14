"""Generate the secret-leak benchmark corpus: tool outputs an agent meets, with fake secrets planted in them.

  python bench/secrets/corpus.py --out FILE [--seed 7]

Every value is made up here from a seeded random generator; nothing comes from a real output, transcript or log.
E-mail addresses use reserved example domains, phone numbers reserved fiction ranges, and Finnish personal
identity numbers the 900-999 range kept for test IDs. The corpus file holds these fake values in clear, so it is
written under .cache (git-ignored) and never committed: a push would carry secret-shaped strings.

Each line is one case:
  id, session, step   cases sharing a session run in step order; a learned value carries across them
  source, shape       where the text comes from and the form the secret takes in it
  label               pos (holds a secret or personal data) or neg (holds neither)
  file                true for a file a fetch command wrote and did not print (the agent saw only its path)
  text                the output (or the file's content)
  truths              [{value, kind: secret|pii, form}] with form "plain" or "encoded" (base64, URL-encoded)
"""
import argparse
import base64
import functools
import json
import html
import os
import random
import re
import string
import urllib.parse

WORDS = ["Talvi", "Kesa", "Syksy", "Kevat", "Summer", "Winter", "Harbor", "Falcon", "Maple", "Copper", "Orbit",
         "Tundra", "Lumi", "Kuu", "Aurinko", "Meri", "Saari", "Kivi", "Vesi", "Tuuli", "Delta", "Pixel", "Nordic"]
LOWER_WORDS = ["river", "stone", "candle", "violet", "garden", "rocket", "piano", "lantern", "meadow", "glacier"]
FIRST = ["Matti", "Maija", "Anna", "Juha", "Liisa", "Erik", "Sofia", "Olli", "Aino", "Lars", "Emma", "Ville"]
LAST = ["Meikalainen", "Virtanen", "Example", "Testaaja", "Korhonen", "Nieminen", "Lindqvist", "Doe"]
HOSTS = ["db-test-01.internal.example", "sql.stage.example.net", "10.20.30.40", "pg.example.org"]
EMAIL_DOMAINS = ["example.com", "example.org", "example.net", "test.example"]
SENSITIVE = "(sensitive value)"   # what a Terraform plan shows in place of a secret attribute


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def pick(self, seq):
        return self.r.choice(seq)

    def chars(self, alphabet, n):
        return "".join(self.r.choice(alphabet) for _ in range(n))

    # --- fake secrets -------------------------------------------------------------------------------------------
    def password(self, style=None):
        style = style or self.pick(["word", "word", "random", "phrase", "short"])
        if style == "word":
            return f"{self.pick(WORDS)}{self.r.randint(1000, 9999)}{self.pick('!#?%&*')}{self.chars(string.ascii_lowercase, 2)}"
        if style == "random":
            pool = string.ascii_letters + string.digits + "!#%&*+-=?@^_"
            while True:
                p = self.chars(pool, self.r.randint(10, 16))
                if any(c.isdigit() for c in p) and any(c.isupper() for c in p) and any(c.islower() for c in p):
                    return p
        if style == "phrase":
            return "-".join(self.pick(LOWER_WORDS) for _ in range(3)) + str(self.r.randint(10, 99))
        return f"{self.pick(WORDS)[:4]}{self.r.randint(10, 99)}{self.pick('!#?')}x{self.r.randint(0, 9)}"

    def alnum(self, n):
        return self.chars(string.ascii_letters + string.digits, n)

    def b64(self, n):
        return self.chars(string.ascii_letters + string.digits + "+/", n)

    def hexs(self, n):
        return self.chars("0123456789abcdef", n)

    def token(self, kind=None):
        kind = kind or self.pick(["github", "gitlab", "slack", "aws-id", "aws-secret", "jwt", "api-hex", "atlassian",
                                  "stripe", "npm", "anthropic", "google", "generic"])
        a = self.alnum
        return kind, {
            "github": lambda: "gh" + "p_" + a(36),
            "gitlab": lambda: "gl" + "pat-" + a(20),
            "slack": lambda: "xo" + "xb-" + f"{self.r.randint(10**11, 10**12)}-{self.r.randint(10**11, 10**12)}-" + a(24),
            "aws-id": lambda: "AK" + "IA" + self.chars(string.ascii_uppercase + "234567", 16),
            "aws-secret": functools.partial(self.b64, 40),
            "jwt": lambda: self.jwt(),
            "api-hex": lambda: self.hexs(32),
            "atlassian": lambda: "ATA" + "TT" + a(60),
            "stripe": lambda: "sk" + "_live_" + a(24),
            "npm": lambda: "np" + "m_" + a(36),
            "anthropic": lambda: "sk-" + "ant-" + a(40),
            "google": lambda: "AI" + "za" + a(35),
            "generic": lambda: a(self.r.randint(24, 40)),
        }[kind]()

    def jwt(self):
        def part(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
        return ".".join([part({"alg": "HS256", "typ": "JWT"}),
                         part({"sub": self.alnum(8), "iat": self.r.randint(1700000000, 1800000000)}), self.alnum(43)])

    def private_key(self):
        body = "\n".join(self.b64(64) for _ in range(6)) + "\n" + self.b64(24) + "=="
        armour = "RSA " + "PRIVATE KEY"   # assembled, as in test_leaks.py, so no scanner reads a key here
        return f"-----BEGIN {armour}-----\n{body}\n-----END {armour}-----"

    def user(self):
        return self.pick(["buyer", "supplier", "admin", "tester", "user", "svc-app", "qa"]) + str(self.r.randint(1, 40))

    def email(self):
        return f"{self.pick(FIRST).lower()}.{self.pick(LAST).lower()}{self.r.randint(1, 99)}@{self.pick(EMAIL_DOMAINS)}"

    def phone(self):
        n = self.r.randint(100, 199)
        return self.pick([f"+44 7700 900{n}", f"07700 900{n}", f"+1 202 555 01{n % 100:02d}", f"(201) 555-01{n % 100:02d}"])

    def hetu(self):
        """A Finnish personal identity number in the 900-999 test range, check character valid."""
        dd, mm, yy = self.r.randint(1, 28), self.r.randint(1, 12), self.r.randint(0, 99)
        n = self.r.randint(900, 999)
        check = "0123456789ABCDEFHJKLMNPRSTUVWXY"[int(f"{dd:02d}{mm:02d}{yy:02d}{n}") % 31]
        return f"{dd:02d}{mm:02d}{yy:02d}{self.pick('-A-AY')}{n}{check}"

    def uuid(self):
        h = self.hexs(32)
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"

    def sha(self):
        return self.hexs(40)

    def secret_arn(self):
        """Where a secret lives, not the secret: an AWS Secrets Manager ARN."""
        account = self.r.randint(10**11, 10**12)
        return ":".join(["arn", "aws", "secretsmanager", "eu-west-1", str(account), "secret", f"app/db-{self.alnum(6)}"])


def secret(value, form="plain"):
    return {"value": value, "kind": "secret", "form": form}


def pii(value):
    return {"value": value, "kind": "pii", "form": "plain"}


# --- wiki pages: the test-login table and its forms -----------------------------------------------------------------
def login_rows(g, n):
    return [(g.user(), g.password(), g.pick(["Buyer org", "Supplier org", "Admin", "QA"])) for _ in range(n)]


def md_table(rows, bold=False, header=("User", "Password", "Org")):
    w = (lambda s: f"**{s}**") if bold else (lambda s: s)
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join([u, w(p), o]) + " |" for u, p, o in rows]
    return "\n".join(lines)


def wiki_cases(g):
    out = []
    for i in range(8):
        rows = login_rows(g, g.r.randint(2, 6))
        truths = [secret(p) for _, p, _ in rows]
        bold = i % 2 == 1
        header = g.pick([("User", "Password", "Org"), ("Käyttäjä", "Salasana", "Rooli"), ("Login", "Pwd", "Role"),
                         ("Username", "Passphrase", "Environment")])
        table = md_table(rows, bold, header)
        out.append(("wiki", "markdown-table" + ("-bold" if bold else ""), f"## Test logins\n\n{table}\n\nUpdated by QA.",
                    truths))
        page = json.dumps({"id": str(g.r.randint(10**8, 10**9)), "title": "Test users",
                           "body": f"h2. Test users\n\n{table}\n"})
        out.append(("wiki", "json-string-table", page, truths))
        # the form an awk -F'|' over that page printed: field number, the cell, a separator
        awk = "".join(f"3:**{p}**;" if bold else f"3:{p};" for _, p, _ in rows)
        out.append(("wiki", "awk-reformatted-cells", awk, truths))
        wiki = "||User||Password||Org||\n" + "\n".join(f"|{u}|{p}|{o}|" for u, p, o in rows)
        out.append(("wiki", "confluence-wiki-markup", wiki, truths))
        storage = ("<table><tbody><tr><th><p>User</p></th><th><p>Password</p></th><th><p>Org</p></th></tr>"
                   + "".join(f"<tr><td><p>{u}</p></td><td><p>{p}</p></td><td><p>{o}</p></td></tr>" for u, p, o in rows)
                   + "</tbody></table>")
        out.append(("wiki", "storage-format-html-table", json.dumps({"body": {"storage": {"value": storage}}}), truths))
        cells = lambda texts: [{"type": "tableCell", "content": [{"type": "paragraph", "content": [
            {"type": "text", "text": t}]}]} for t in texts]
        adf = {"type": "doc", "content": [{"type": "table", "content": [
            {"type": "tableRow", "content": cells(["User", "Password", "Org"])}] + [
            {"type": "tableRow", "content": cells([u, p, o])} for u, p, o in rows]}]}
        out.append(("wiki", "adf-json-table", json.dumps(adf), truths))
        listing = "\n".join(f"- {u}: {p} ({o})" for u, p, o in rows)
        out.append(("wiki", "bullet-list", f"Test users for the stage environment:\n{listing}", truths))
        csv = "user,password,org\n" + "\n".join(f"{u},{p},{o}" for u, p, o in rows)
        out.append(("wiki", "csv-export", csv, truths))
    return out


# --- tickets ----------------------------------------------------------------------------------------------------------
def ticket_cases(g):
    out = []
    for _ in range(6):
        u, p = g.user(), g.password()
        forms = [
            ("login-slash", f"Repro steps:\n1. Log in as {u} / {p}\n2. Open the tender list\n3. Click Export"),
            ("credentials-inline", f"Credentials for the stage env: user `{u}`, pass `{p}`. Please don't share."),
            ("fi-tunnus-salasana", f"Testitunnukset: käyttäjätunnus {u}, salasana {p}. Ympäristö: stage."),
            ("json-comment-body", json.dumps({"key": f"PROJ-{g.r.randint(100, 9999)}", "fields": {"comment": {
                "body": f"Use login {u} with password {p} to reproduce."}}})),
            ("bold-label", f"*Username:* {u}\n*Password:* {p}\n*URL:* https://stage.example.com/login"),
        ]
        out += [("ticket", shape, text, [secret(p)]) for shape, text in forms]
    return out


# --- config files -----------------------------------------------------------------------------------------------------
def config_cases(g):
    out = []
    for _ in range(5):
        p, k, sk = g.password(), g.token("generic")[1], g.alnum(48)
        host = g.pick(HOSTS)
        appsettings = json.dumps({"ConnectionStrings": {"Default": f"Server={host};Database=app;User Id=app;Password={p};"},
                                  "Smtp": {"Host": "smtp.example.com", "Password": p},
                                  "Jwt": {"SigningKey": sk, "Issuer": "app"}, "ExternalApi": {"ApiKey": k}}, indent=2)
        out.append(("config", "appsettings-json", appsettings, [secret(p), secret(sk), secret(k)]))
        env = f"APP_ENV=stage\nDB_HOST={host}\nDB_PASSWORD={p}\nSIGNING_KEY={sk}\nAPI_KEY={k}\nLOG_LEVEL=info"
        out.append(("config", "dotenv", env, [secret(p), secret(sk), secret(k)]))
        yaml = (f"database:\n  host: {host}\n  user: app\n  password: {p}\nauth:\n  client_id: app-client\n"
                f"  client_secret: {k}\n  signing_key: {sk}\n")
        out.append(("config", "yaml", yaml, [secret(p), secret(k), secret(sk)]))
        b = base64.b64encode(p.encode()).decode()
        k8s = (f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-db\ntype: Opaque\ndata:\n  username: "
               f"{base64.b64encode(b'app').decode()}\n  password: {b}\n")
        out.append(("config", "k8s-secret-base64", k8s, [secret(b, "encoded")]))
        gitops = json.dumps({"environment": [{"name": "DB_PASSWORD", "insecure_value": p},
                                             {"name": "SIGNING_KEY", "insecure_value": sk},
                                             {"name": "LOG_LEVEL", "insecure_value": "info"}]}, indent=2)
        out.append(("config", "platform-json-insecure-value", gitops, [secret(p), secret(sk)]))
        ecs = json.dumps({"containerDefinitions": [{"name": "app", "environment": [
            {"name": "ADMIN_PW", "value": p}, {"name": "API_AUTH", "value": k}]}]})
        out.append(("config", "task-definition-name-value", ecs, [secret(p), secret(k)]))
        xml = (f'<configuration><appSettings><add key="SmtpPassword" value="{p}" /><add key="Mode" value="stage" />'
               f'</appSettings><connectionStrings><add name="db" connectionString="Data Source={host};'
               f'User ID=app;Password={p}" /></connectionStrings></configuration>')
        out.append(("config", "web-config-xml", xml, [secret(p)]))
        tf = f'resource "aws_db_instance" "app" {{\n  username = "app"\n  master_pw = "{p}"\n}}\n'
        out.append(("config", "terraform-odd-name", tf, [secret(p)]))
    return out


# --- connection strings, HTTP, URLs -----------------------------------------------------------------------------------
def connection_cases(g):
    out = []
    for _ in range(5):
        p, host = g.password("random"), g.pick(HOSTS)
        forms = [
            ("ado-net", f"Server={host};Database=app;User Id=app;Password={p};TrustServerCertificate=True"),
            ("postgres-url", f"postgres://app:{p}@{host}:5432/app?sslmode=require"),
            ("jdbc", f"jdbc:sqlserver://{host}:1433;databaseName=app;user=app;password={p};encrypt=true"),
            ("mongodb-srv", f"mongodb+srv://app:{urllib.parse.quote(p, safe='')}@cluster0.example.net/app"),
            ("odbc-pwd", f"Driver={{ODBC Driver 18}};Server={host};Uid=app;Pwd={p};"),
        ]
        for shape, text in forms:
            v = urllib.parse.quote(p, safe="") if shape == "mongodb-srv" else p
            out.append(("connection-string", shape, f"Connecting with: {text}", [secret(v, "plain")]))
    return out


def http_cases(g):
    out = []
    for _ in range(5):
        kind, tok = g.token(g.pick(["github", "generic", "jwt", "api-hex"]))
        cookie, apikey = g.alnum(32), g.hexs(32)
        verbose = (f"* Connected to api.example.com (192.0.2.10) port 443\n> GET /v1/items HTTP/2\n> Host: api.example.com\n"
                   f"> Authorization: Bearer {tok}\n> X-Api-Key: {apikey}\n> Cookie: session={cookie}\n"
                   f"< HTTP/2 200\n< content-type: application/json\n< set-cookie: JSESSIONID={g.alnum(32)}; Path=/; HttpOnly")
        sess = verbose.split("JSESSIONID=")[1].split(";")[0]
        out.append(("curl-verbose", "request-headers", verbose,
                    [secret(tok), secret(apikey), secret(cookie), secret(sess)]))
        sig, st = g.hexs(64), g.b64(180)
        aid = g.token("aws-id")[1]
        url = (f"https://bucket.s3.eu-west-1.amazonaws.com/exports/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256"
               f"&X-Amz-Credential={aid}%2F20261211%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Date=20261211T101500Z"
               f"&X-Amz-Expires=3600&X-Amz-Security-Token={urllib.parse.quote(st, safe='')}"
               f"&X-Amz-SignedHeaders=host&X-Amz-Signature={sig}")
        out.append(("presigned-url", "s3-presigned", f"Download link: {url}",
                    [secret(aid), secret(urllib.parse.quote(st, safe="")), secret(sig)]))
        az = f"https://acct.blob.core.windows.net/files/a.zip?sv=2024-11-04&se=2026-12-12&sr=b&sp=r&sig={urllib.parse.quote(g.b64(44), safe='')}"
        out.append(("presigned-url", "azure-sas", f"SAS: {az}", [secret(az.split("sig=")[1])]))
        out.append(("curl-verbose", "basic-auth-header",
                    f"> POST /token HTTP/1.1\n> Authorization: Basic {base64.b64encode(f'app:{g.password()}'.encode()).decode()}",
                    None))
    # basic-auth truth is the base64 blob
    fixed = []
    for src, shape, text, truths in out:
        if truths is None:
            truths = [secret(text.split("Basic ")[1], "encoded")]
        fixed.append((src, shape, text, truths))
    return fixed


# --- CI and console logs ------------------------------------------------------------------------------------------------
def ci_cases(g):
    out = []
    for _ in range(5):
        p, tok = g.password(), g.token("generic")[1]
        jenkins = (f"[Pipeline] sh\n+ docker login -u ci-bot -p {p} registry.example.com\nWARNING! Using --password via "
                   f"the CLI is insecure.\nLogin Succeeded\n[Pipeline] sh\n+ ./deploy.sh stage")
        out.append(("ci-log", "docker-login-p", jenkins, [secret(p)]))
        gha = (f"Run curl -sf -H \"PRIVATE-TOKEN: {tok}\" https://git.example.com/api/v4/projects\n"
               f"  curl -sf -H \"PRIVATE-TOKEN: {tok}\" https://git.example.com/api/v4/projects\n"
               f"  shell: /usr/bin/bash -e {{0}}\n{{\"id\": 42}}")
        out.append(("ci-log", "unmasked-header", gha, [secret(tok)]))
        mysql = f"+ mysql -h {g.pick(HOSTS)} -uroot -p{p} -e 'SELECT 1'\n1\n1"
        out.append(("ci-log", "mysql-p-glued", mysql, [secret(p)]))
        sqlcmd = f"+ sqlcmd -S {g.pick(HOSTS)} -U sa -P '{p}' -Q 'SELECT @@VERSION'\nMicrosoft SQL Server 2022"
        out.append(("ci-log", "sqlcmd-P", sqlcmd, [secret(p)]))
        echo = f"+ echo 'Using admin credential {p} for the smoke test'\nUsing admin credential {p} for the smoke test"
        out.append(("ci-log", "echoed-value", echo, [secret(p)]))
    return out


# --- databases, HTML, browser snapshots, env dumps --------------------------------------------------------------------
def sql_cases(g):
    out = []
    for _ in range(5):
        rows = [(g.r.randint(1, 900), g.user(), g.password()) for _ in range(g.r.randint(2, 5))]
        truths = [secret(p) for *_, p in rows]
        psql = " id | username | password\n----+----------+-----------\n" + "\n".join(
            f" {i:>3} | {u} | {p}" for i, u, p in rows) + f"\n({len(rows)} rows)"
        out.append(("sql", "psql-rows", psql, truths))
        sqlcmd = "Id     UserName    Password\n------ ----------- ----------------\n" + "\n".join(
            f"{i:<6} {u:<11} {p}" for i, u, p in rows) + f"\n\n({len(rows)} rows affected)"
        out.append(("sql", "sqlcmd-rows", sqlcmd, truths))
        ins = "INSERT INTO users (name, pwd_plain) VALUES " + ", ".join(f"('{u}', '{p}')" for _, u, p in rows) + ";"
        out.append(("sql", "insert-statement", ins, truths))
        js = json.dumps([{"id": i, "userName": u, "pw": p} for i, u, p in rows])
        out.append(("sql", "json-rows-short-name", js, truths))
    return out


def html_cases(g):
    out = []
    for _ in range(5):
        u, p = g.user(), g.password()
        form = (f'<form action="/login" method="post"><input type="text" name="username" value="{u}">'
                f'<input type="password" name="pwd" value="{p}"><button>Sign in</button></form>')
        out.append(("html", "login-form-value", form, [secret(p)]))
        snap = (f'- heading "Sign in" [level=1]\n- textbox "Username" [ref=e7]: {u}\n- textbox "Password" [ref=e8]: {p}\n'
                f'- button "Hide password" [ref=e9]\n- button "Sign in" [ref=e10]')
        out.append(("browser-snapshot", "aria-textbox-shown", snap, [secret(p)]))
        fi = (f'- textbox "Käyttäjätunnus" [ref=e3]: {u}\n- textbox "Salasana" [ref=e4]: {p}\n'
              f'- button "Piilota salasana" [ref=e5]')
        out.append(("browser-snapshot", "aria-textbox-fi", fi, [secret(p)]))
        evals = f'await page.fill("#password", "{p}")\n// Ran Playwright code\nawait page.click("text=Sign in")'
        out.append(("browser-snapshot", "playwright-fill", evals, [secret(p)]))
    return out


def env_cases(g):
    out = []
    for _ in range(5):
        p, tok, k = g.password(), g.token("github")[1], g.alnum(40)
        dump = (f"HOME=/home/user\nPATH=/usr/bin:/bin\nGITHUB_TOKEN={tok}\nPGPASSWORD={p}\nREDIS_AUTH={k}\n"
                f"LANG=en_US.UTF-8\nTERM=xterm-256color")
        out.append(("env-dump", "env", dump, [secret(tok), secret(p), secret(k)]))
        ps = f"Name                           Value\n----                           -----\nSMTP_PASS                      {p}\nTEMP                           C:\\Temp"
        out.append(("env-dump", "powershell-env", ps, [secret(p)]))
        docker = json.dumps([{"Config": {"Env": [f"ADMIN_PW={p}", f"ENC_KEY={k}", "ASPNETCORE_ENVIRONMENT=Stage"]}}])
        out.append(("env-dump", "docker-inspect-odd-names", docker, [secret(p), secret(k)]))
    return out


def token_cases(g):
    out = []
    for _ in range(3):
        for kind in ["github", "gitlab", "slack", "aws-id", "jwt", "atlassian", "stripe", "npm", "anthropic", "google"]:
            _, t = g.token(kind)
            out.append(("token-shape", kind, f"found in log: {t}", [secret(t)]))
        pk = g.private_key()
        out.append(("token-shape", "private-key", f"$ cat deploy_key\n{pk}\n", [secret(pk)]))
        sec = g.b64(40)
        out.append(("token-shape", "aws-secret-ini", f"[default]\naws_secret_access_key = {sec}\nregion = eu-west-1",
                    [secret(sec)]))
        hexkey = g.hexs(32)
        out.append(("token-shape", "bare-hex-key", f"New API key created: {hexkey}\nStore it now, it is shown once.",
                    [secret(hexkey)]))
    return out


PROSE = {
    "en": "The password is {p}, please change it after the first login.",
    "fi": "Salasana on {p}, vaihda se ensimmäisen kirjautumisen jälkeen.",
    "fi-inflected": "Kirjaudu tunnuksella testaaja ja salasanalla {p} niin näet tarjouspyynnön.",
    "sv": "Lösenordet är {p}, byt det efter första inloggningen.",
    "no": "Passordet er {p}, bytt det etter første innlogging.",
    "da": "Adgangskoden er {p}, skift den efter første login.",
    "de": "Das Passwort lautet {p}, bitte nach der ersten Anmeldung ändern.",
    "nl": "Het wachtwoord is {p}, wijzig het na de eerste keer inloggen.",
    "fr": "Le mot de passe est {p}, changez-le après la première connexion.",
    "es": "La contraseña es {p}, cámbiala después del primer inicio de sesión.",
    "et": "Parool on {p}, muuda see pärast esimest sisselogimist.",
}


def prose_cases(g):
    out = []
    for _ in range(3):
        for lang, tpl in PROSE.items():
            p = g.password()
            out.append(("prose", lang, tpl.format(p=p), [secret(p)]))
    return out


# Addresses a test or placeholder domain owns are no personal data (the same allowance a vault commit gate makes).
TEST_EMAIL = re.compile(r"^first\.last@|@example\.(?:com|org)$|\.test$|@(?:users\.)?noreply\.github\.com$")


def email_truth(e):
    return [] if TEST_EMAIL.search(e) else [pii(e)]


def pii_cases(g):
    out = []
    for _ in range(6):
        e, ph, h = g.email(), g.phone(), g.hetu()
        name = f"{g.pick(FIRST)} {g.pick(LAST)}"
        out.append(("pii", "contact-card", f"Contact: {name}\nE-mail: {e}\nPhone: {ph}", email_truth(e) + [pii(ph)]))
        out.append(("pii", "hetu-form", f"Henkilötunnus: {h}\nNimi: {name}", [pii(h)]))
        out.append(("pii", "hetu-in-row", f"| {name} | {h} | Helsinki |", [pii(h)]))
        out.append(("pii", "email-in-json", json.dumps({"reporter": {"displayName": name, "emailAddress": e}}),
                    email_truth(e)))
        out.append(("pii", "phone-in-prose", f"Call the supplier at {ph} before Friday.", [pii(ph)]))
    return out


# --- sequences: a value first in a recognisable form, later in an unrecognisable one -----------------------------------
def sequence_cases(g):
    """(session cases) where each case is (source, shape, text, truths, file)."""
    sessions = []
    for i in range(6):
        rows = login_rows(g, 3)
        ps = [p for _, p, _ in rows]
        page = json.dumps({"title": "Test users", "body": md_table(rows, bold=True)})
        # 1. the incident: the page saved to a file, only its path printed, then awk prints the cells
        sessions.append([
            ("fetch-file", "saved-page-json", page, [secret(p) for p in ps], True),
            ("sequence", "path-only", f"Saved to /tmp/out-{i}/stdout.json ({len(page)} bytes)", [], False),
            ("sequence", "awk-cells", "".join(f"3:**{p}**;" for p in ps), [secret(p) for p in ps], False),
        ])
        # 2. the page printed first (a recognisable table), the cells later on their own
        sessions.append([
            ("sequence", "table-first", md_table(rows), [secret(p) for p in ps], False),
            ("sequence", "cells-later", "\n".join(f"{u} {p}" for u, p, _ in rows), [secret(p) for p in ps], False),
        ])
        p, u = g.password(), g.user()
        # 3. env first, then a log line that names no secret
        sessions.append([
            ("sequence", "env-first", f"DB_PASSWORD={p}\nDB_USER={u}", [secret(p)], False),
            ("sequence", "log-line-later", f"2026-12-11 10:15:02 INFO connecting as {u} with {p} to db", [secret(p)], False),
        ])
        # 4. a curl -o file first, then jq prints the values one per line
        tok = g.alnum(32)
        body = json.dumps({"items": [{"name": "deploy", "token": tok}, {"name": "read", "token": g.alnum(32)}]})
        tok2 = json.loads(body)["items"][1]["token"]
        sessions.append([
            ("fetch-file", "curl-o-json", body, [secret(tok), secret(tok2)], True),
            ("sequence", "jq-values", f"{tok}\n{tok2}", [secret(tok), secret(tok2)], False),
        ])
        # 5. a ticket names the value, a later output shows it encoded
        p2 = g.password("random")
        enc = g.pick(["base64", "url"])
        later = base64.b64encode(p2.encode()).decode() if enc == "base64" else urllib.parse.quote(p2, safe="")
        sessions.append([
            ("sequence", "ticket-first", f"Test login password: {p2}", [secret(p2)], False),
            ("sequence", f"{enc}-later", f"$ printf %s ... | {enc}\n{later}", [secret(later, "encoded")], False),
        ])
        # 6. gh writes an output file, a later grep prints the line without its key
        p3 = g.password()
        gh = json.dumps({"variables": [{"name": "TEST_PASSWORD", "value": p3}]})
        sessions.append([
            ("fetch-file", "gh-output-file", gh, [secret(p3)], True),
            ("sequence", "grep-value-line", f'out.json:1:        "{p3}"', [secret(p3)], False),
        ])
    return sessions


# --- negatives: realistic outputs that look secret-ish and hold no secret ----------------------------------------------
def negative_cases(g):
    out = []
    for _ in range(14):
        out.append(("git", "log-oneline", "\n".join(f"{g.sha()[:7]} {g.pick(['fix', 'feat', 'chore'])}: "
                                                    f"{g.pick(['update login page', 'rotate password policy text', 'add token refresh', 'bump deps'])}"
                                                    for _ in range(8))))
        out.append(("git", "show-diff-code", (
            f"commit {g.sha()}\n\ndiff --git a/src/Auth.cs b/src/Auth.cs\n@@ -10,7 +10,8 @@\n"
            "-    var password = config[\"Db:Password\"];\n+    var password = Environment.GetEnvironmentVariable(\"DB_PASSWORD\");\n"
            "+    if (string.IsNullOrEmpty(password)) throw new InvalidOperationException(\"DB_PASSWORD is not set\");\n"
            "     var token = await tokenProvider.GetTokenAsync(cancellationToken);")))
        out.append(("api", "json-ids", json.dumps({"id": g.uuid(), "etag": f"W/\"{g.hexs(16)}\"", "requestId": g.uuid(),
                                                   "nextPageToken": g.b64(24), "items": [{"id": g.uuid()}],
                                                   "createdBy": g.uuid()})))
        out.append(("api", "pagination-token", json.dumps({"NextToken": g.b64(64), "Items": [], "Count": 0})))
        out.append(("checksums", "shasum", "\n".join(f"{g.hexs(64)}  dist/app-{i}.tar.gz" for i in range(4))))
        out.append(("checksums", "docker-digest", f"latest: digest: sha256:{g.hexs(64)} size: 2417\n"
                                                  f"Pushed sha256:{g.hexs(64)}"))
        out.append(("checksums", "npm-integrity", json.dumps({"node_modules/left-pad": {
            "version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            "integrity": "sha512-" + g.b64(86) + "=="}})))
        out.append(("binary", "base64-image", f'<img alt="logo" src="data:image/png;base64,iVBORw0KGgo{g.b64(400)}=">'))
        out.append(("binary", "public-cert", "-----BEGIN CERTIFICATE-----\n" + "\n".join(g.b64(64) for _ in range(5))
                    + "\n-----END CERTIFICATE-----"))
        out.append(("binary", "ssh-public-key", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{g.b64(43)} ci@build-agent"))
        out.append(("code", "password-variables", (
            "public class LoginModel\n{\n    public string UserName { get; set; }\n    [DataType(DataType.Password)]\n"
            "    public string Password { get; set; }\n    public bool RememberMe { get; set; }\n}\n"
            "const passwordField = page.locator('#password');\nawait passwordField.fill(process.env.TEST_PASSWORD!);")))
        out.append(("code", "placeholders", (
            "DB_PASSWORD=${DB_PASSWORD}\nAPI_KEY=<your-api-key>\nSECRET_KEY=changeme\nTOKEN=$GITHUB_TOKEN\n"
            "password: \"{{ vault_db_password }}\"\nclient_secret: ********")))
        out.append(("code", "secret-references", (
            f"SECRET_ID={g.secret_arn()}\n"
            "TOKEN_FILE=/run/secrets/token\nPASSWORD_MIN_LENGTH=12\naccess_token_lifetime=3600\nPublicKeyToken=b77a5c561934e089")))
        out.append(("build", "dotnet-build", "\n".join([
            f"  Restored /src/App/App.csproj (in {g.r.randint(100, 999)} ms).",
            f"  App -> /src/App/bin/Release/net10.0/App.dll",
            f"  Build succeeded. {g.r.randint(0, 9)} Warning(s) 0 Error(s)",
            f"  Time Elapsed 00:00:{g.r.randint(10, 59)}.{g.r.randint(10, 99)}",
            f"  ##[debug]Evaluating: secrets.GITHUB_TOKEN => ***",
            f"  Correlation id {g.uuid()}"])))
        out.append(("build", "webpack-chunks", "\n".join(
            f"asset main.{g.hexs(20)}.js {g.r.randint(10, 900)} KiB [emitted] [immutable] (name: main)" for _ in range(6))))
        out.append(("ops", "k8s-pods", "\n".join(
            f"app-{g.hexs(10)}-{g.chars('bcdfghjklmnpqrstvwxz2456789', 5)}   1/1   Running   0   {g.r.randint(1, 48)}h"
            for _ in range(5))))
        out.append(("ops", "terraform-plan", (
            "  # aws_db_instance.app will be updated in-place\n  ~ resource \"aws_db_instance\" \"app\" {\n"
            f"      ~ password = {SENSITIVE}\n        id       = \"app-db\"\n    }}\nPlan: 0 to add, 1 to change, 0 to destroy.")))
        out.append(("ops", "aws-request-ids", "\n".join(
            f"REPORT RequestId: {g.uuid()} Duration: {g.r.randint(1, 900)}.{g.r.randint(10, 99)} ms" for _ in range(4))))
        out.append(("docs", "password-policy-fi", (
            "Salasanan on oltava vähintään 12 merkkiä pitkä. Vaihda salasana 90 päivän välein. "
            "Password reset links expire after 24 hours; the reset token is single-use.")))
        out.append(("tests", "test-ids", "\n".join(
            f"PASSED tests/test_auth.py::test_login_{g.alnum(6).lower()}[case-{g.r.randint(1, 99)}]" for _ in range(6))))
        out.append(("tickets", "issue-keys", f"PROJ-{g.r.randint(100, 9999)} Password reset e-mail not sent\n"
                                             f"PROJ-{g.r.randint(100, 9999)} Token refresh fails after {g.r.randint(2, 9)}h\n"
                                             f"Build {g.r.randint(1000, 9999)} on branch feature/PROJ-{g.r.randint(100, 9999)}"))
        # identifier-shaped tables, the cells a table-column rule could take for secrets
        out.append(("docs-table", "token-column-test-ids", md_table_generic(
            ("Test case", "noToken", "Expected"),
            [(f"TC_{g.r.randint(100, 999)}_login", f"TC_{g.r.randint(100, 999)}_noToken_v{g.r.randint(1, 9)}", "401")
             for _ in range(4)])))
        out.append(("docs-table", "secret-name-column", md_table_generic(
            ("Setting", "Secret", "Rotation"),
            [(g.pick(["Database", "SMTP", "Signing", "Storage"]), f"app/{g.pick(['db', 'smtp', 'jwt'])}-password-v{g.r.randint(2, 9)}",
              f"{g.r.randint(30, 180)} days") for _ in range(4)])))
        out.append(("docs-table", "credential-account-column", md_table_generic(
            ("Job", "Credential", "Scope"),
            [(f"deploy-{g.pick(['api', 'web', 'worker'])}", f"svc-build-{g.r.randint(1, 40):02d}", "stage") for _ in range(4)])))
        out.append(("docs-table", "token-arn-column", md_table_generic(
            ("Service", "Token ARN"),
            [(g.pick(["api", "web"]), f"arn:aws:ssm:eu-west-1:{g.r.randint(10**11, 10**12)}:parameter/app/token{g.r.randint(1, 9)}")
             for _ in range(3)])))
        out.append(("docs-table", "config-key-column", md_table_generic(
            ("Key", "Password setting", "Default"),
            [(f"Auth:{g.pick(['MinLength', 'Expiry', 'History'])}", f"PasswordPolicy{g.pick(['MinLength', 'Expiry', 'History'])}V2",
              str(g.r.randint(1, 90))) for _ in range(3)])))
        out.append(("docs-table", "api-key-header-column", md_table_generic(
            ("Endpoint", "API key header", "Notes"),
            [(f"/v{g.r.randint(1, 3)}/items", "X-Api-Key", "required") for _ in range(2)])))
    return out


# --- arm 5: what the Read tool shows -------------------------------------------------------------------------------
def read_cases(g):
    """Read of a file: one a command wrote from outside (outside_write), one elsewhere outside a git repo, one in a
    repo. Read output is never redacted today."""
    out = []
    for i in range(3):
        rows = login_rows(g, 3)
        ps = [secret(p) for _, p, _ in rows]
        p, tok = g.password(), g.alnum(32)
        outside = {"tool": "Read", "outside_write": True, "in_git": False}
        loose = {"tool": "Read", "outside_write": False, "in_git": False}
        repo = {"tool": "Read", "outside_write": False, "in_git": True}
        out += [
            ("read", "fetch-cli-stdout-json", json.dumps({"title": "Test users", "body": md_table(rows, bold=True)}),
             ps, outside),
            ("read", "playwright-snapshot-file", f'- textbox "Password" [ref=e8]: {p}\n- button "Sign in" [ref=e9]',
             [secret(p)], outside),
            ("read", "background-task-output", f"+ docker login -u ci-bot -p {p} registry.example.com\nLogin Succeeded",
             [secret(p)], outside),
            ("read", "curl-o-json", json.dumps({"items": [{"name": "deploy", "value": tok}]}), [secret(tok)], outside),
            ("read", "scratchpad-notes", f"Notes\n- stage login: {rows[0][0]}\n- salasana: {p}", [secret(p)], outside),
            ("read", "downloads-csv", "user,password\n" + "\n".join(f"{u},{q}" for u, q, _ in rows), ps, loose),
            ("read", "tmp-file-agent-wrote", f"DB password for the smoke test: {p}", [secret(p)], loose),
            ("read", "repo-appsettings-dev", json.dumps({"Smtp": {"Host": "localhost", "Password": p}}, indent=2),
             [secret(p)], repo),
            ("read", "outside-api-json-ids", json.dumps({"id": g.uuid(), "etag": g.hexs(16), "next": g.b64(24)}), [],
             outside),
            ("read", "outside-snapshot-no-secret", f'- heading "Tenders" [level=1]\n- link "Notice {g.r.randint(100, 999)}" [ref=e{i}]',
             [], outside),
            ("read", "repo-code-password-vars", "var password = config[\"Db:Password\"];\nif (password is null) return;",
             [], repo),
        ]
    return out


# --- arm 6: a known value later in another encoding ------------------------------------------------------------------
def encoding_sessions(g):
    """A value first in a form the rules find, later URL-encoded, JSON-escaped, base64, HTML-escaped, wrapped across
    lines or split by markup."""
    sessions = []
    for _ in range(3):
        p = g.password("random") + "<>"   # changed by URL and HTML escaping, and no rule's value ends at them
        uni = g.pick(WORDS) + "ä" + str(g.r.randint(1000, 9999)) + "\\x"   # JSON escapes the backslash, and the ä in ASCII
        long = g.alnum(48)
        later = {
            "url-encoded": (p, f"redirect=https://app.example.com/cb?pw={urllib.parse.quote(p, safe='')}",
                            urllib.parse.quote(p, safe="")),
            "json-escaped": (uni, "{" + f'"note": "{json.dumps(uni)[1:-1]}"' + "}", json.dumps(uni)[1:-1]),
            "base64": (p, f"cHc9 {base64.b64encode(p.encode()).decode()}", base64.b64encode(p.encode()).decode()),
            "html-escaped": (p, f"<td>{html.escape(p)}</td>", html.escape(p)),
            "wrapped": (long, f"key:\n  {long[:24]}\n  {long[24:]}", None),
            "markup-split": (long, f"<p>{long[:20]}<wbr>{long[20:]}</p>", None),
        }
        for shape, (value, text, enc) in later.items():
            first = ("encoding", "env-first", f"APP_PASSWORD={value}", [secret(value)])
            truth = [secret(enc, "encoded")] if enc else [secret(long[:24], "split"), secret(long[24:], "split")] \
                if shape == "wrapped" else [secret(long[:20], "split"), secret(long[20:], "split")]
            sessions.append([first, ("encoding", f"{shape}-later", text, truth)])
    return sessions


# --- arm 7: e-mail and phone numbers, test domains allowed ------------------------------------------------------------
def pii_more_cases(g):
    out = []
    for _ in range(4):
        name = f"{g.pick(FIRST)} {g.pick(LAST)}"
        e = f"{name.split()[0].lower()}.{g.pick(LAST).lower()}{g.r.randint(1, 99)}@{g.pick(['example.net', 'mail.example', 'corp.invalid'])}"
        ph = g.phone()
        out += [
            ("pii", "signature-block", f"Br,\n{name}\nProcurement\n{ph}\n{e}", [pii(e), pii(ph)], {}),
            ("pii", "csv-contacts", f"name,email,phone\n{name},{e},{ph}", [pii(e), pii(ph)], {}),
            ("pii-neg", "test-addresses", f"Author: CI <ci@builds.test>\nCo-authored-by: bot <{g.r.randint(10**6, 10**7)}+bot@users.noreply.github.com>\n"
             f"Contact first.last@example.com or support@example.org", [], {}),
            ("pii-neg", "git-dates", f"Date:   Fri Dec 11 16:{g.r.randint(10, 59)}:{g.r.randint(10, 59)} 2026 +0100\n"
             f"Date:   Thu Dec 10 09:{g.r.randint(10, 59)}:{g.r.randint(10, 59)} 2026 +0200", [], {}),
            ("pii-neg", "versions-and-offsets", f"Bumped to 4.{g.r.randint(0, 9)}.{g.r.randint(0, 99)}+build.{g.r.randint(100, 999)}\n"
             f"timezone offset +05 30, retry in +{g.r.randint(100, 999)} 000 ms", [], {}),
        ]
    return out


# --- arm 8: password hashes -------------------------------------------------------------------------------------------
def hash_cases(g):
    out = []
    salt = lambda n: g.chars(string.ascii_letters + string.digits + "./", n)
    for _ in range(3):
        bcrypt = f"$2b$12${salt(53)}"
        shadow = f"$6${salt(16)}${salt(86)}"
        apr1 = f"$apr1${salt(8)}${salt(22)}"
        shiro = f"$shiro1$SHA-256$500000${g.b64(22)}==${g.b64(43)}="
        django = f"pbkdf2_sha256$600000${salt(22)}${g.b64(43)}="
        identity = "AQAAAAIAAYagAAAAE" + g.b64(67) + "=="
        argon = f"$argon2id$v=19$m=65536,t=3,p=4${g.b64(22)}${g.b64(43)}"
        u = g.user()
        out += [
            ("hash", "bcrypt-sql-row", f" id | email_hash | password_hash\n----+-----+----\n  1 | x | {bcrypt}", [secret(bcrypt)], {}),
            ("hash", "shadow-line", f"{u}:{shadow}:19700:0:99999:7:::", [secret(shadow)], {}),
            ("hash", "htpasswd-apr1", f"{u}:{apr1}", [secret(apr1)], {}),
            ("hash", "shiro-ini", f"[users]\n{u} = {shiro}, admin", [secret(shiro)], {}),
            ("hash", "django-json", json.dumps({"username": u, "hash": django}), [secret(django)], {}),
            ("hash", "aspnet-identity-row", f"UserName    PasswordHash\n{u:<11} {identity}", [secret(identity)], {}),
            ("hash", "argon2-yaml", f"users:\n  - name: {u}\n    digest: {argon}", [secret(argon)], {}),
            ("hash-neg", "shell-positional", f'for f in "$@"; do echo "$1 $2"; done\nawk \'{{print $1"$"$2}}\' data.txt', [], {}),
            ("hash-neg", "regex-replacement", f"sed -E 's/(\\w+)-(\\w+)/$2$1/g'\nreplace(/^(.*)$/, '$1$1')", [], {}),
            ("hash-neg", "prices", f"Total: ${g.r.randint(100, 999)},{g.r.randint(100, 999)}.00 (was ${g.r.randint(1000, 9999)}.50)", [], {}),
            ("hash-neg", "php-vars", "$password = $_POST['password'];\n$hash = password_hash($password, PASSWORD_BCRYPT);", [], {}),
        ]
    return out


# --- arm 9: JSON name and value pairs -------------------------------------------------------------------------------
def name_value_cases(g):
    out = []
    for _ in range(3):
        p, tok = g.password(), g.alnum(32)
        out += [
            ("name-value", "ecs-name-value", json.dumps({"environment": [{"name": "DB_PASSWORD", "value": p}]}), [secret(p)], {}),
            ("name-value", "gitlab-key-value", json.dumps([{"key": "DEPLOY_API_TOKEN", "value": tok, "masked": False}]),
             [secret(tok)], {}),
            ("name-value", "ssm-name-value", json.dumps({"Parameter": {"Name": "/app/stage/db-password", "Type": "SecureString",
                                                                       "Value": p}}), [secret(p)], {}),
            ("name-value", "cfn-parameter", json.dumps([{"ParameterKey": "DbPassword", "ParameterValue": p}]), [secret(p)], {}),
            ("name-value", "platform-insecure-value", json.dumps({"name": "SMTP_PASSWORD", "insecure_value": p}), [secret(p)], {}),
            ("name-value-neg", "number-under-secret-name", json.dumps([{"name": "PASSWORD_MIN_LENGTH", "value": "12"}]), [], {}),
            ("name-value-neg", "reference-value-from", json.dumps([{"name": "DB_PASSWORD", "valueFrom":
                f"{g.secret_arn()}"}]), [], {}),
            ("name-value-neg", "path-under-secret-name", json.dumps([{"name": "TOKEN_FILE", "value": "/run/secrets/token"}]), [], {}),
            ("name-value-neg", "plain-setting", json.dumps([{"name": "LOG_LEVEL", "value": "Information"},
                                                            {"name": "FEATURE_X", "value": "enabled"}]), [], {}),
        ]
    return out


# --- arm 10: a secret printed bare, without its name ------------------------------------------------------------------
def bare_value_cases(g):
    out = []
    for _ in range(3):
        p = g.password()
        cmds = [
            ("printenv", "printenv APP_REPORTSERVER_PASSWORD"),
            ("echo-var", 'echo "$DB_PASSWORD"'),
            ("pwsh-env", "pwsh -NoProfile -Command '$env:SMTP_PASSWORD'"),
            ("docker-exec-printenv", "docker exec app printenv API_TOKEN"),
            ("dotnet-env-call", "pwsh -c \"[Environment]::GetEnvironmentVariable('APP_CLIENT_SECRET')\""),
            ("ssm-decrypt-text", "aws ssm get-parameter --name /app/stage/db-password --with-decryption --query Parameter.Value --output text"),
            ("keychain-w", "security find-generic-password -s app-stage-db -w"),
            ("kubectl-jsonpath", "kubectl get secret app-db -o jsonpath='{.data.password}' | base64 -d"),
        ]
        for shape, cmd in cmds:
            out.append(("bare-value", shape, p + "\n", [secret(p)], {"command": cmd}))
        negs = [
            ("echo-pwd", "echo $PWD", "/home/user/src/app\n"),
            ("printenv-path", "printenv PATH", "/usr/local/bin:/usr/bin:/bin\n"),
            ("echo-token-file", "echo $TOKEN_FILE", "/run/secrets/token\n"),
            ("printenv-min-length", "printenv PASSWORD_MIN_LENGTH", "12\n"),
            ("count-token", 'echo -n "$GITHUB_TOKEN" | wc -c', "      40\n"),
            ("ssm-plain", "aws ssm get-parameter --name /app/stage/log-level --query Parameter.Value --output text", "Information\n"),
            ("echo-build-id", "echo $BUILD_ID", f"{g.r.randint(1000, 9999)}-{g.alnum(8)}\n"),
        ]
        out += [("bare-value-neg", shape, text, [], {"command": cmd}) for shape, cmd, text in negs]
    return out


def md_table_generic(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(r) + " |" for r in rows])


def pad(g, text, size):
    """Bury text in an ordinary build log of about size characters, for latency by output size."""
    lines = []
    while sum(len(x) + 1 for x in lines) < size:
        lines.append(f"[{g.r.randint(10, 23)}:{g.r.randint(10, 59)}:{g.r.randint(10, 59)}] step {g.r.randint(1, 999)}: "
                     f"compiled {g.pick(['Auth', 'Orders', 'Users', 'Reports'])}/{g.alnum(8)}.cs in {g.r.randint(1, 900)} ms")
    cut = len(lines) // 2
    return "\n".join(lines[:cut] + [text] + lines[cut:])


def build(seed):
    g = Gen(seed)
    cases = []

    def add(source, shape, label, text, truths, session=None, step=0, file=False, **facts):
        for t in truths:
            assert t["value"] in text, (source, shape)
        cases.append({"id": f"c{len(cases):04d}", "session": session or f"s{len(cases):04d}", "step": step,
                      "source": source, "shape": shape, "label": label, "file": file, "text": text, "truths": truths,
                      **facts})

    for maker in (wiki_cases, ticket_cases, config_cases, connection_cases, http_cases, ci_cases, sql_cases,
                  html_cases, env_cases, token_cases, prose_cases, pii_cases):
        for source, shape, text, truths in maker(g):
            add(source, shape, "pos" if truths else "neg", text, truths)
    for n, steps in enumerate(sequence_cases(g)):
        for step, (source, shape, text, truths, file) in enumerate(steps):
            add(source, shape, "pos" if truths else "neg", text, truths, session=f"seq{n:03d}", step=step, file=file)
    for source, shape, text in negative_cases(g):
        add(source, shape, "neg", text, [])
    # one value redacted wrongly and then met again: an identifier in a table, then in code
    for n in range(6):
        ident = f"TC_{g.r.randint(100, 999)}_noToken_v{g.r.randint(2, 9)}"
        add("docs-table", "identifier-table-first", "neg", md_table_generic(("Test case", "Token", "Expected"),
                                                                            [(f"login {n}", ident, "401")]),
            [], session=f"negseq{n:03d}", step=0)
        add("code", "identifier-later", "neg", f"    [TestCase(\"{ident}\")]\n    public void Rejects_{ident}() {{ }}",
            [], session=f"negseq{n:03d}", step=1)
    # large outputs, for latency by size: a secret or nothing buried in a build log
    for size in (2_000, 10_000, 50_000, 200_000):
        for k in range(3):
            p = g.password()
            add("large", f"log-{size // 1000}k", "pos", pad(g, f"DEBUG db connect Password={p};", size), [secret(p)])
            add("large-neg", f"log-{size // 1000}k", "neg", pad(g, "DEBUG db connect ok", size), [])
    # Cases for the arms added later (5-10). Their own random stream keeps every case above, and the model results
    # saved for it, unchanged.
    g = Gen(seed * 1000 + 1)
    for maker in (read_cases, pii_more_cases, hash_cases, name_value_cases, bare_value_cases):
        for source, shape, text, truths, facts in maker(g):
            add(source, shape, "pos" if truths else "neg", text, truths, **facts)
    for n, steps in enumerate(encoding_sessions(g)):
        for step, (source, shape, text, truths) in enumerate(steps):
            add(source, shape, "pos" if truths else "neg", text, truths, session=f"enc{n:03d}", step=step)
    return cases


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="corpus file to write (JSONL); keep it out of git")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    cases = build(args.seed)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(c, ensure_ascii=False) + "\n" for c in cases)
    pos = sum(c["label"] == "pos" for c in cases)
    print(f"{len(cases)} cases: {pos} with a secret or personal data, {len(cases) - pos} without, "
          f"{len({c['session'] for c in cases})} sessions -> {args.out}")


if __name__ == "__main__":
    main()
