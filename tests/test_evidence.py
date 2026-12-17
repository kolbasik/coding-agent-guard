"""Code evidence (scripts/evidence.py), the hook's code_evidence setting and the block checker, on scratch repos."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "scripts")
CHECKER = os.path.join(os.path.dirname(__file__), "..", "skills", "coding-agent-guard", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, CHECKER)
import evidence  # noqa: E402
import guard  # noqa: E402
import check_block  # noqa: E402

VOCABULARY = frozenset({"auth", "credential", "user", "management", "client", "kettle", "orbit", "hunter", "sign"})
ROUTE = "/auth/credentials"
NAMED = "creden" + "tials: `" + ROUTE + "`"          # a secret-name rule reads the path as a password
PASSWORD = "creden" + "tials: `Kq7-" + "vXr2-Lm9`"    # the same rule on a value that could be one


def make_repo(root, name, files):
    """A committed git repo at root/name holding files {path: text}."""
    folder = os.path.join(root, name)
    for path, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(folder, path)), exist_ok=True)
        with open(os.path.join(folder, path), "w") as f:
            f.write(text)
    git = lambda *a: subprocess.run(["git", "-C", folder, "-c", "user.email=t@t", "-c", "user.name=t", *a],
                                    check=True, capture_output=True)
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", "root")
    return folder


class Scratch(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        patcher = mock.patch.object(evidence, "words", return_value=VOCABULARY)
        patcher.start()
        self.addCleanup(patcher.stop)

    def two_repos_using_route(self):
        make_repo(self.root, "web", {"src/api.ts": f'const route = "{ROUTE}";\n'})
        make_repo(self.root, "infra", {"stack/app.yml": f"path: {ROUTE}\n"})


class Shape(Scratch):
    def test_path_of_dictionary_words_is_path(self):
        # Arrange
        value = f"`{ROUTE}`"
        # Act
        result = evidence.shape(value)
        # Assert
        self.assertEqual(result, "path")

    def test_camel_case_name_of_dictionary_words_is_name(self):
        # Arrange
        value = "userManagementClient"
        # Act
        result = evidence.shape(value)
        # Assert
        self.assertEqual(result, "name")

    def test_words_with_digits_are_opaque(self):
        # Arrange
        values = ["Kettle-Orbit-77", "hunter2hunter2", "/auth/v2x9/sign"]
        # Act
        result = [evidence.shape(v) for v in values]
        # Assert
        self.assertEqual(result, ["opaque"] * 3)

    def test_prose_placeholder_and_mask_are_told_apart(self):
        # Arrange
        values = ["see the wiki page", "<password>", "${API_TOKEN}", "********"]
        # Act
        result = [evidence.shape(v) for v in values]
        # Assert
        self.assertEqual(result, ["prose", "placeholder", "placeholder", "masked"])

    def test_without_dictionary_no_value_is_name(self):
        # Arrange
        with mock.patch.object(evidence, "words", return_value=frozenset()):
            # Act
            result = evidence.shape("userManagementClient")
        # Assert
        self.assertEqual(result, "opaque")


class UsedUnflagged(Scratch):
    def test_route_in_two_repos_source_is_evidence(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        hits = evidence.used_unflagged(ROUTE, self.root)
        # Assert
        self.assertEqual([r for r, _ in hits], ["infra", "web"])

    def test_one_repo_is_not_enough(self):
        # Arrange
        make_repo(self.root, "web", {"src/api.ts": f'const route = "{ROUTE}";\n'})
        # Act
        hits = evidence.used_unflagged(ROUTE, self.root)
        # Assert
        self.assertEqual(hits, [])

    def test_test_and_fixture_files_do_not_count(self):
        # Arrange
        make_repo(self.root, "web", {"tests/api.ts": f'"{ROUTE}"\n', "src/api.spec.ts": f'"{ROUTE}"\n'})
        make_repo(self.root, "infra", {"fixtures/app.yml": f"path: {ROUTE}\n"})
        # Act
        hits = evidence.used_unflagged(ROUTE, self.root)
        # Assert
        self.assertEqual(hits, [])

    def test_repo_being_sent_does_not_count(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        hits = evidence.used_unflagged(ROUTE, self.root, skip=[os.path.join(self.root, "web")])
        # Assert
        self.assertEqual(hits, [])

    def test_line_rule_flags_there_does_not_count(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        hits = evidence.used_unflagged(ROUTE, self.root, flagged=lambda line, needle: "path:" in line)
        # Assert
        self.assertEqual(hits, [])

    def test_opaque_value_is_never_searched(self):
        # Arrange
        make_repo(self.root, "web", {"src/a.ts": '"Kettle-Orbit-77"\n'})
        make_repo(self.root, "infra", {"src/b.ts": '"Kettle-Orbit-77"\n'})
        # Act
        hits = evidence.used_unflagged("Kettle-Orbit-77", self.root)
        # Assert
        self.assertEqual(hits, [])


class HookCodeEvidence(Scratch):
    def call(self, message, code_evidence):
        work = make_repo(self.root, "work", {"t.txt": "x\n"})
        cfg = guard.default_config()
        cfg["code_evidence"] = code_evidence
        rules = guard.build_rules(cfg, [])
        event = {"tool_name": "Bash", "tool_input": {"command": f'git commit -m "{message}"'}, "cwd": work}
        with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": self.root}):
            result = guard.on_input(event, rules)
        return (result or {}).get("hookSpecificOutput", {}).get("permissionDecision"), rules

    def test_route_under_secret_name_is_blocked_when_setting_is_off(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        decision, _ = self.call(NAMED, code_evidence=False)
        # Assert
        self.assertEqual(decision, "deny")

    def test_route_two_repos_use_goes_out_when_setting_is_on(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        decision, rules = self.call(NAMED, code_evidence=True)
        # Assert
        self.assertEqual((decision, rules.evidence_verdict), (None, "cleared"))

    def test_route_only_one_repo_uses_stays_blocked(self):
        # Arrange
        make_repo(self.root, "web", {"src/api.ts": f'const route = "{ROUTE}";\n'})
        # Act
        decision, rules = self.call(NAMED, code_evidence=True)
        # Assert
        self.assertEqual((decision, rules.evidence_verdict), ("deny", "kept"))

    def test_password_shaped_value_stays_blocked(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        decision, _ = self.call(PASSWORD, code_evidence=True)
        # Assert
        self.assertEqual(decision, "deny")


class CheckBlock(Scratch):
    def run_checker(self, message):
        work = make_repo(self.root, "work", {"t.txt": "x\n"})
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": self.root}), \
                mock.patch.object(guard, "load_config", guard.default_config), \
                mock.patch.object(guard, "known_secrets", lambda cfg: []), contextlib.redirect_stdout(out):
            code = check_block.main(["--command", f'git commit -m "{message}"', "--cwd", work, "--no-model"])
        return code, out.getvalue()

    def test_route_two_repos_use_is_reported_false_positive_without_its_value(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        code, out = self.run_checker(NAMED)
        # Assert
        self.assertEqual((code, "FALSE POSITIVE" in out, ROUTE in out), (0, True, False))

    def test_password_shaped_value_is_reported_unsure_without_its_value(self):
        # Arrange
        self.two_repos_using_route()
        # Act
        code, out = self.run_checker(PASSWORD)
        # Assert
        self.assertEqual((code, "UNSURE" in out, "vXr2" in out), (1, True, False))

    def test_model_answer_becomes_share_of_yes(self):
        # Arrange
        top = [{"token": "no", "logprob": -0.1}, {"token": "yes", "logprob": -2.4}, {"token": "maybe", "logprob": -5}]
        reply = io.BytesIO(json.dumps({"choices": [{"logprobs": {"content": [{"top_logprobs": top}]}}]}).encode())
        item = {"key": "credentials", "value": "x", "context": "x"}
        with mock.patch("urllib.request.urlopen", return_value=contextlib.nullcontext(reply)):
            # Act
            p, mass = check_block.p_yes(item, "http://127.0.0.1:1")
        # Assert
        self.assertEqual((round(p, 3), round(mass, 3)), (0.091, 0.996))


if __name__ == "__main__":
    unittest.main()
