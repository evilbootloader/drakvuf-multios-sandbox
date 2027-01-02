"""`make web_sandbox` ends at its first failure, and never drops a database.

Until 2027-01-01 a Postgres that did not answer was taken for one without a database: the recipe dropped the cluster, made an
empty one and could end with 0. A store that could not be stopped, or an nginx that could not be reloaded, was passed over the same
way. The whole recipe runs here, and what it sends is carried out on a platform of stand-ins that remember what they did. The
certificates are issued by the real tls/issue-cert.sh, so each of its steps fails once too.
"""
from __future__ import annotations

import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from sandboxd.tests.test_makefile_platform_owner import COMMIT, CONFIRM, MAKEFILE, ROOT, Host, pytestmark  # noqa: F401

#: The services, as a platform has them that runs since yesterday
SERVICES = ("postgresql", "garage", "sandbox-api", "nginx")
#: These run for real on the platform. The ones that change something are noted down, and can fail as the stand-ins can
PLAIN = ("bash", "dirname", "env", "touch")
NOTED = ("chmod", "install", "mkdir", "mv", "rm", "sed")
#: These only read. They have a list and a number of their own, $UNREAD_AT, because they run at the same time as what feeds them. 2 is
#: how grep says that it could not look. 1 would be its "no"
FILTERS = ("cat", "cut", "grep", "head")
FILTER = """#!/bin/bash
S={state}; line="${{0##*/}} $*"; printf '%s\\n' "${{line//$'\\n'/ }}" >> $S/read
mapfile -t read < $S/read; [ "${{#read[@]}}" != "$UNREAD_AT" ] || {{ echo "${{0##*/}}: read error" >&2; exit 2; }}
exec {real} "$@"
"""
#: Each is noted down as one line. Number $FAIL_AT of them fails without doing anything
NOTE = """#!/bin/bash
S={state}; line="${{0##*/}} $*"; printf '%s\\n' "${{line//$'\\n'/ }}" >> $S/did
mapfile -t did < $S/did; [ "${{#did[@]}}" != "$FAIL_AT" ] || {{ echo "${{0##*/}}: failed" >&2; exit 1; }}
"""
STAND_INS = {
    **dict.fromkeys(["adduser", "apt", "apt-get", "chown", "git", "sha256sum", "sleep"], ""),
    "useradd": "[ ! -e $S/installed ] || { echo 'user exists' >&2; exit 9; }\n",
    "id": "[ -e $S/installed ]\n",
    # Debian's `postgresql` only stands for the cluster's own unit: it is active while that one is not
    "systemctl": 'case "$1" in\n'
                 '  stop) rm -f $S/runs/$2;;\n'
                 '  start) [ -e $S/runs/$2 ] || echo new > $S/runs/$2;;\n'
                 '  restart) echo new > $S/runs/$2;;\n'
                 '  reload) [ -e $S/runs/$2 ] || { echo "$2.service is not active, cannot reload." >&2; exit 1; };;\n'
                 'esac\n',
    "psql": '[ ! -e $S/no-answer ] || { echo "psql: error: connection to server on socket failed" >&2; exit 2; }\n'
            'case "$*" in\n'
            # A database that somebody marked as a template is left out when the question leaves templates out
            '  *pg_database*) shopt -s nullglob; cd $S/databases; all=(postgres); [[ $* == *datistemplate* ]] || all+=(template1 template0)\n'
            '    for name in *; do [[ $* == *datistemplate* && $(< $name) == *template* ]] || all+=($name); done; echo "${all[*]}";;\n'
            '  *"-d sandbox_platform"*) [ -e $S/databases/sandbox_platform ];;\n'
            'esac\n',
    # Not called by anything. They are here so that a recipe that calls them again loses something
    "pg_dropcluster": "rm -f $S/databases/* $S/role\n",
    "pg_createcluster": "",
    "createuser": '[ ! -e $S/role ] || { echo "role already exists" >&2; exit 1; }; touch $S/role\n',
    "createdb": '[ -e $S/role ] && [ ! -e "$S/databases/${@: -1}" ] || { echo "no such role, or the database exists" >&2; exit 1; }\n'
                'echo empty > "$S/databases/${@: -1}"\n',
    "su": 'exec bash -c "${@: -1}"\n',
    "sudo": 'shift 2; exec env "$@"\n',
    "python3": f'if [ "$1 $2" = "-m venv" ]; then {shutil.which("mkdir")} -p $3/bin; cp $S/python $3/bin/python; cp $S/python $3/bin/pip; fi\n',
    "garage": '[ -e $S/runs/garage ] || { echo "Error: unable to connect to the daemon" >&2; exit 1; }\n'
              'case "$*" in *"node id"*) echo abc@127.0.0.1;; esac\n',
    # A certificate names the number of the key that signed it. As the real one, it reads the files it is given, and signs for a CA
    # only with that CA's key
    "openssl": 'case "$*" in *-issuer*) echo "issuer=CN=DRAKVUF sandbox internal CA"; exit;; *rand*) echo 00ff; exit;; esac\n'
               'what="$1 $2"; while [ $# -gt 0 ]; do case $1 in\n'
               '  -key|-in|-CA|-CAkey) [ -s "$2" ] || { echo "Could not open $2" >&2; exit 1; }; declare "${1#-}=$2"; shift;;\n'
               '  -out) out=$2; shift;;\nesac; shift; done\n'
               'case $what in\n'
               '  "genrsa "*) echo "key ${#did[@]}" > "$out";;\n'
               '  "req -x509") echo "CA of $(< "$key")" > "$out";;\n'
               '  "req -new") echo "request" > "$out";;\n'
               '  "x509 -req") [ "$(< "$CA")" = "CA of $(< "$CAkey")" ] || { echo "CA certificate and CA private key do not match" >&2; exit 1; }\n'
               '    echo "signed by $(< "$CAkey")" > "$out";;\n'
               'esac\n',
    "shred": f'{shutil.which("rm")} -f "${{@:2}}"\n',
    "nginx": "",
    # The download, and the three questions to the web front
    "curl": 'if [[ "$*" == *garage.new* ]]; then echo garage > "$2"; exit; fi\n'
            '[ -e $S/runs/nginx ] && [ -e $S/runs/sandbox-api ] || exit 7\n'
            'case "${@: -1}" in */healthz) printf 200;; */claim) printf 404;; */analysis) printf 403;; esac\n',
}
#: The programs of the checkout. `python` is also the worker's: one that exists already is refused, as create_worker.py does it
PYTHON = """case "$*" in
  *create_worker.py*)
    [ ! -e $S/no-worker ] || { echo "psycopg.OperationalError: connection failed" >&2; exit 1; }
    [ ! -e $S/installed ] || { echo "worker '$2' already exists; pass --rotate to replace its credential" >&2; exit 1; }
    echo "created worker $2";;
esac
"""
#: The real one is run in test_provision.py
PROVISION = "umask 077; [ -e $E/api.env ] || echo S3_SECRET_KEY=x > $E/api.env\n"
ISSUE_CERT = (ROOT / "tls/issue-cert.sh").read_text()


class Platform(Host):
    """A Dom0, and its platform. `installed`: one that is in use, with jobs in its database."""

    def __init__(self, tmp: Path, installed: bool = True, makefile: str = MAKEFILE):
        root = tmp / "host"
        super().__init__(tmp, makefile=makefile.replace("/usr/local/bin/garage", f"{root}/usr/local/bin/garage"))
        self.state, self.etc = tmp / "state", root / "etc/sandbox_platform"
        bin_, src = tmp / "platform-bin", root / "opt/platform/src"
        for made in (bin_, self.state / "runs", self.state / "databases", root / "usr/local/bin", root / "srv", root / "etc/nginx/conf.d",
                     root / "etc/nginx/sites-enabled", src / "platform/garage", src / "automation", src / "tls"):
            made.mkdir(parents=True, exist_ok=True)
        note = NOTE.format(state=self.state)
        for tool, does in STAND_INS.items():
            self._program(bin_ / tool, note + does)
        for tool in NOTED:
            # No user of the platform exists here
            owners = 'a=(); while [ $# -gt 0 ]; do case $1 in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; set -- "${a[@]}"\n'
            self._program(bin_ / tool, note + (owners if tool == "install" else "") + f'exec {shutil.which(tool)} "$@"\n')
        for tool in FILTERS:
            self._program(bin_ / tool, FILTER.format(state=self.state, real=shutil.which(tool)))
        for tool in (*PLAIN, "cp"):
            (bin_ / tool).symlink_to(shutil.which(tool))
        self._program(self.state / "python", note + PYTHON)
        self._program(src / "platform/garage/provision.sh", note + f"E={self.etc}\n" + PROVISION)
        self._program(src / "tls/issue-cert.sh", ISSUE_CERT)
        for file in ("platform/garage/objects.conf", "automation/web-front.conf"):
            (src / file).write_text("new\n")
        self._program(self.tmp / "bin/ssh", self.asked + f'n=$(grep -c "^ssh " {self.log})\n'
                      f'[ "$n" != "$LOST_AT" ] || {{ echo "ssh: connection lost" >&2; exit 255; }}\n'
                      f'exec env PATH={bin_} bash -c "$line"\n')
        self._program(self.tmp / "bin/openssl", self.note + '[ -z "$NO_OPENSSL" ] || exit 127\necho 00ff\n')
        (self.tmp / "bin/env").symlink_to(shutil.which("env"))
        (self.state / "runs/postgresql").write_text("old\n")
        if installed:
            self.install()
        assert self.make("platform_is_ours", CONFIRM).returncode == 0

    def install(self) -> None:
        (self.state / "installed").touch()
        (self.state / "role").touch()
        (self.state / "databases/sandbox_platform").write_text("jobs\n")
        for service in SERVICES:
            (self.state / "runs" / service).write_text("old\n")
        (self.etc / "tls").mkdir(parents=True)
        for file in ("ca.crt", *(f"{name}.{kind}" for name in ("sandbox_web", "s3bucket_web", "dom0-lab") for kind in ("crt", "key"))):
            (self.etc / "tls" / file).write_text("x\n")
        (self.etc / "api.env").write_text("S3_SECRET_KEY=x\nJWT_SIGNING_KEY=the-first\n")
        (self.etc / "api.env").chmod(0o600)
        (self.etc.parent / "garage.toml").write_text("the-first\n")
        (self.etc.parents[1] / "opt/platform/src/.git").mkdir()

    def deploy(self, **env):
        """`make web_sandbox`, as somebody types it. `carried_out`: the commands that ran on the platform. `read`: those that only
        read. `said`: the lines it printed. make prints the recipe too, so a part of one is no proof."""
        for log in ("did", "read"):
            (self.state / log).write_text("")
        done = self.make("web_sandbox", env={key: str(value) for key, value in env.items()})
        done.carried_out, done.read = ([line.replace(f"{self.tmp}/host/", "/") for line in (self.state / log).read_text().splitlines()]
                                       for log in ("did", "read"))
        done.said = done.stdout.splitlines()
        return done

    def database(self) -> str | None:
        file = self.state / "databases/sandbox_platform"
        return file.read_text().strip() if file.exists() else None

    def keys(self) -> list[str]:
        return [line for line in (self.etc / "api.env").read_text().splitlines() if line.startswith("JWT_SIGNING_KEY=")]

    def readable_secrets(self) -> list[str]:
        """The files that hold one and that every user of the platform can read."""
        return [file.name for file in self.etc.parent.rglob("*") if file.is_file() and file.stat().st_mode & 0o004
                and re.search(r"rpc_secret|admin_token|JWT_SIGNING_KEY=|S3_SECRET_KEY=", file.read_text())]

    def files(self) -> dict[str, str]:
        """What a finished run leaves below /etc: each file's mode and text. A key's number is another one each time."""
        return {str(file.relative_to(self.etc.parent)): f"{file.stat().st_mode & 0o777:o} " + re.sub(r"key \d+", "key", file.read_text().replace(str(self.tmp), ""))
                for file in self.etc.parent.rglob("*") if file.is_file()}

    def signed_by(self) -> set[str]:
        """The keys behind the certificates that are in use, the CA's own included: one, or some of them are refused."""
        return {re.search(r"key \d+|x", file.read_text())[0] for file in (self.etc / "tls").glob("*.crt")}

    def runs(self) -> dict[str, str]:
        return {file.name: file.read_text().strip() for file in (self.state / "runs").iterdir()}


def changed_postgres(done) -> list[str]:
    return [line for line in done.carried_out if line.startswith(("pg_dropcluster", "pg_createcluster", "dropdb", "createdb", "createuser"))]


@pytest.fixture
def platform(tmp_path):
    return Platform(tmp_path)


# --- when nothing is wrong ----------------------------------------------------------------------

def test_a_run_on_a_platform_in_use_keeps_what_it_has_and_starts_the_services_again(platform):
    done = platform.deploy()
    assert done.returncode == 0, done.stderr[-2000:]
    assert platform.database() == "jobs" and not changed_postgres(done)
    assert platform.runs() == {"postgresql": "old", "garage": "new", "sandbox-api": "new", "nginx": "new"}
    assert platform.keys() == ["JWT_SIGNING_KEY=the-first"]
    assert (platform.etc.parent / "garage.toml").read_text() == "the-first\n"
    assert any(f"checkout --quiet --detach {COMMIT}" in line for line in done.carried_out)
    assert "worker dom0-1 exists already; make sandboxd rotates its token" in done.said


def test_a_new_platform_gets_its_database_once(tmp_path):
    platform = Platform(tmp_path, installed=False)
    done = platform.deploy()
    assert done.returncode == 0, done.stderr[-2000:]
    # A cluster that the package made without a locale is SQL_ASCII: the database has to name its own, and template0
    assert changed_postgres(done) == ["createuser platform", "createdb -O platform -E UTF8 --locale=C.UTF-8 -T template0 sandbox_platform"]
    assert platform.database() == "empty" and set(platform.runs()) == set(SERVICES)
    assert len(platform.signed_by()) == 1 and not (platform.etc / "tls/ca.key").exists()
    env = (platform.etc / "api.env").read_text()
    assert env.startswith("S3_SECRET_KEY=x\n") and "JWT_SIGNING_KEY=00ff\n" in env, "the template goes behind what provision.sh wrote"
    assert "created worker dom0-1" in done.said
    assert (platform.etc.parent / "garage.toml").stat().st_mode & 0o777 == 0o640

    (platform.state / "databases/sandbox_platform").write_text("jobs\n")
    (platform.state / "installed").touch()
    again = platform.deploy()
    assert again.returncode == 0, again.stderr[-2000:]
    assert platform.database() == "jobs" and not changed_postgres(again)


def test_an_nginx_that_is_down_is_started(platform):
    """It was reloaded first, which fails on one that is down, and then it was never started."""
    (platform.state / "runs/nginx").unlink()
    done = platform.deploy()
    assert done.returncode == 0, done.stderr[-2000:]
    assert platform.runs()["nginx"] == "new"


# --- the database -------------------------------------------------------------------------------

@pytest.mark.parametrize("installed", [True, False], ids=["in use", "new"])
def test_a_postgres_that_does_not_answer_is_not_an_empty_one(tmp_path, installed):
    platform = Platform(tmp_path, installed=installed)
    (platform.state / "no-answer").touch()
    before = platform.database(), platform.runs()
    done = platform.deploy()
    assert done.returncode != 0
    assert not changed_postgres(done) and (platform.database(), platform.runs()) == before
    assert "pg_database" in done.carried_out[-1], "nothing runs after it"
    assert "connection to server" in done.stderr and "Nothing was dropped" in done.stderr and "TROUBLESHOOTING" in done.stderr

    (platform.state / "no-answer").unlink()
    assert platform.deploy().returncode == 0
    assert platform.database() == ("jobs" if installed else "empty")


@pytest.mark.parametrize("left", [{}, {"kept_aside": "jobs"}, {"sandbox_platform_old": "jobs"}, {"kept_aside": "a template with jobs"}],
                         ids=["nothing", "a copy", "one named like it", "a template"])
@pytest.mark.parametrize("env", [True, False], ids=["api.env", "no api.env"])
def test_a_database_that_is_not_there_costs_no_other_one(tmp_path, left, env):
    """The others can be all that is left of it, a copy made before a restore for example. A platform that has an api.env had the
    database, and an empty one in its place would look like a good end."""
    platform = Platform(tmp_path)
    databases = platform.state / "databases"
    (databases / "sandbox_platform").unlink()
    for name, holds in left.items():
        (databases / name).write_text(holds)
    if not env:
        (platform.etc / "api.env").unlink()
    done = platform.deploy()
    assert {file.name: file.read_text() for file in databases.iterdir()} == left | ({} if env else {"sandbox_platform": "empty\n"})
    if not env:
        assert done.returncode == 0, done.stderr[-2000:]
        return
    assert done.returncode != 0 and not changed_postgres(done)
    assert "no database sandbox_platform" in done.stderr and "Nothing was dropped" in done.stderr
    assert done.stderr.count("Postgres has: " + " ".join(["postgres", "template1", "template0", *left])) == 1
    assert "pg_database" in done.carried_out[-1], "nothing runs after it"


@pytest.mark.parametrize("env", [True, False], ids=["api.env", "no api.env"])
def test_a_database_that_is_marked_as_a_template_is_there(tmp_path, env):
    """For an hour on 2027-01-01 the question left templates out, and the cluster of such a one was dropped."""
    platform = Platform(tmp_path)
    (platform.state / "databases/sandbox_platform").write_text("a template with jobs")
    if not env:
        (platform.etc / "api.env").unlink()
    done = platform.deploy()
    assert done.returncode == 0, done.stderr[-2000:]
    assert platform.database() == "a template with jobs" and not changed_postgres(done)


def test_no_target_drops_a_database():
    """A list of names does not show that a cluster holds nothing: `postgres` itself can have tables."""
    commands = "\n".join(line for line in MAKEFILE.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"pg_dropcluster|pg_createcluster|dropdb|\bDROP\b|initdb", commands)


def test_what_the_two_refusals_point_to_is_there():
    text = (ROOT / "docs/TROUBLESHOOTING.md").read_text()
    for said in ("Postgres does not list its databases", "Postgres has no database sandbox_platform"):
        assert said in MAKEFILE and said in text


# --- every other failure ------------------------------------------------------------------------

#: The commands whose failure does not end the run, and why that hides nothing
MAY_FAIL = {
    r"useradd ": "the user is there already. Without it, the next commands that need it fail",
    r"(su - postgres -c )?createuser ": "the same: a run that failed at createdb has made the role, and createdb does nothing without it",
    r"id garage": "a question: then the user is made",
    r"openssl x509 .*-issuer": "a question: a certificate that cannot be read is kept, as one that is not ours",
    r"grep -q DRAKVUF sandbox internal CA": "the same question",
    r"shred ": "the file is removed without it",
    r"systemctl status ": "only shown. The web front is asked at the end",
    r"head -5": "the same",
    r"garage .*node id": "provision.sh refuses a store without a layout",
    r"cut -d@ -f1": "the same",
}


def fails_at(tmp: Path, installed: bool, which: str, number: int, whole: dict[str, str]) -> tuple[str, list[str]]:
    """The command that failed, and what is wrong with what came of it."""
    platform = Platform(tmp / f"{which}-{number}", installed=installed)
    done = platform.deploy(**{which: number})
    line = (done.read if which == "UNREAD_AT" else done.carried_out)[number - 1]
    wrong = []
    if not any(re.match(pattern, line) for pattern in MAY_FAIL):
        if done.returncode == 0:
            wrong.append("make ended with 0")
        # What was sent in a pipe to a filter that failed is no new command
        if which == "FAIL_AT" and done.carried_out[number:]:
            wrong.append(f"it went on with {done.carried_out[number:][:2]}")
        if any("create_worker.py" in later for later in done.carried_out[number:]):
            wrong.append("it came to the end")
    if platform.readable_secrets():
        wrong.append(f"everybody can read {platform.readable_secrets()}")
    if installed:
        if platform.database() != "jobs" or platform.keys() != ["JWT_SIGNING_KEY=the-first"] or (platform.etc.parent / "garage.toml").read_text() != "the-first\n":
            wrong.append("it changed what the platform had")
        if changed_postgres(done):
            wrong.append(f"it sent {changed_postgres(done)}")
    # The same again, when what failed is repaired
    again = platform.deploy()
    left = platform.files()
    if again.returncode or {name: text for name, text in left.items() if name in whole} != whole:
        wrong.append(f"the next run ended with {again.returncode}, and other files: {[n for n in whole if left.get(n) != whole[n]]} {again.stderr[-300:]}")
    elif len(platform.signed_by()) != 1 or list((platform.etc / "tls").glob("ca.key*")) or (platform.repo.parent / "host/opt/platform/src/tls/ca").exists():
        wrong.append(f"the next run left certificates of {platform.signed_by()}, or a CA key")
    return line, wrong


@pytest.mark.parametrize("which", ["FAIL_AT", "UNREAD_AT"])
@pytest.mark.parametrize("installed", [True, False], ids=["in use", "new"])
def test_every_command_that_fails_ends_the_run_and_the_next_run_repairs_it(tmp_path, installed, which):
    """One after the other, on a platform of its own each time: a chain of && would hide all but its last one."""
    platform = Platform(tmp_path / "whole", installed=installed)
    whole = platform.deploy()
    lines = whole.read if which == "UNREAD_AT" else whole.carried_out
    assert whole.returncode == 0 and len(lines) > (3 if which == "UNREAD_AT" else 40), whole.stderr[-2000:]
    files = platform.files()
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda n: fails_at(tmp_path, installed, which, n, files), range(1, len(lines) + 1)))
    found = [(line[:150], wrong) for line, wrong in results if wrong]
    assert not found, "\n".join(map(str, found))
    for needed in {"FAIL_AT": ("psql -Atc", "systemctl daemon-reload", "systemctl stop garage", "systemctl enable garage", "systemctl start garage",
                               "systemctl restart sandbox-api", "systemctl restart nginx", "nginx -t"),
                   "UNREAD_AT": ("grep -q ^JWT_SIGNING_KEY=", "grep -n @[A-Z_]*@", "cat")}[which]:
        assert any(line.startswith(needed) for line, _ in results), needed


@pytest.mark.parametrize("crt", [None, "", "CA of key 0\n"], ids=["no certificate", "an empty one", "its certificate"])
def test_a_key_that_a_run_left_is_made_again_only_without_its_certificate(tmp_path, crt):
    """issue-cert.sh leaves none since 2027-01-01. An older one did, and every later run failed at the first certificate."""
    platform = Platform(tmp_path, installed=False)
    ca = platform.repo.parent / "host/opt/platform/src/tls/ca"
    ca.mkdir()
    (ca / "ca.key").write_text("key 0\n")
    if crt is not None:
        (ca / "ca.crt").write_text(crt)
    done = platform.deploy()
    assert done.returncode == 0, done.stderr[-2000:]
    assert len(platform.signed_by()) == 1 and ("key 0" in platform.signed_by()) == bool(crt)


def test_without_a_commit_nothing_is_deployed(platform):
    """`git checkout --detach` without one ends well, and the platform stays on its old commit."""
    done = platform.deploy(NO_COMMIT=1)
    assert done.returncode != 0 and not done.sent and not done.carried_out
    assert "git does not say which commit" in done.stderr
    assert platform.make("web_sandbox", "PLATFORM_SHA=v1.2", env={"NO_COMMIT": "1"}).returncode == 0
    assert any("checkout --quiet --detach v1.2 " in line for line in (platform.state / "did").read_text().splitlines()), "one that was named"


@pytest.mark.parametrize("part", [1, 2, 3])
def test_a_part_that_does_not_get_through_ends_the_run(platform, part):
    """As somebody types it: until then only the third one counted, and the API was restarted in any case."""
    done = platform.deploy(LOST_AT=part)
    assert done.returncode != 0 and len(done.sent) == part
    assert platform.runs()["sandbox-api"] == "old" and platform.database() == "jobs"


def test_without_openssl_on_dom0_no_empty_key_is_sent(tmp_path):
    """The platform keeps an api.env that has a JWT_SIGNING_KEY line, also an empty one."""
    platform = Platform(tmp_path, installed=False)
    done = platform.deploy(NO_OPENSSL=1)
    assert done.returncode != 0 and len(done.sent) == 1
    assert "JWT_SIGNING_KEY" not in (platform.etc / "api.env").read_text()


def test_a_template_that_dom0_cannot_read_ends_the_run(tmp_path):
    """It goes through a pipe, and the end of the pipe, ssh, does well. The next run puts it right."""
    platform = Platform(tmp_path, installed=False)
    template = platform.repo / "automation/api.env.example"
    template.rename(template.with_suffix(".away"))
    done = platform.deploy()
    assert done.returncode != 0 and len(done.sent) == 2
    template.with_suffix(".away").rename(template)
    (platform.state / "installed").touch()
    assert platform.deploy().returncode == 0
    assert "JWT_SIGNING_KEY=00ff\n" in (platform.etc / "api.env").read_text()


def test_a_worker_that_could_not_be_enrolled_does_not_exist_already(platform):
    (platform.state / "no-worker").touch()
    done = platform.deploy()
    assert done.returncode != 0
    assert "psycopg.OperationalError: connection failed" in done.stderr.splitlines()
    assert not any(line.startswith("worker dom0-1") for line in done.said)


def test_the_recipe_knows_what_create_worker_says():
    """It tells a worker that exists from every other failure by these two words."""
    said = (ROOT / "platform/create_worker.py").read_text()
    assert re.search(r'sys\.exit\(\s*f"worker \{args\.worker_id!r\} already exists;', said)
    assert '*"already exists"*)' in MAKEFILE
