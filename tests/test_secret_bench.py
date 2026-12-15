"""bench/secrets: the corpus generator and the harness that scores detector setups on it.

Fake values are assembled at runtime; nothing here is a real secret."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bench", "secrets"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import corpus  # noqa: E402
import harness  # noqa: E402
import leaks  # noqa: E402
import secret_judge_bench  # noqa: E402

VALUE = "Kuu" + "5678#cd"


def case(cid, session, step, text, truths=(), file=False, label=None):
    return {"id": cid, "session": session, "step": step, "source": "t", "shape": "t", "file": file, "text": text,
            "label": label or ("pos" if truths else "neg"),
            "truths": [{"value": v, "kind": "secret", "form": "plain"} for v in truths]}


def run(cases, arm):
    rules = harness.Rules(harness.load_leaks(None))
    spans = {c["id"]: rules.find(c["text"]) for c in cases}
    zero = {c["id"]: 0.0 for c in cases}
    return harness.score_arm(cases, arm, {"rules": spans}, {"rules": zero, "base": zero}, {})


class SpanTests(unittest.TestCase):
    def test_redacted_ranges_are_found_and_adjacent_markers_merge(self):
        # Arrange
        original = f"a={VALUE};b=tok-{VALUE} end"
        redacted = "a=[REDACTED:password];b=[REDACTED:x][REDACTED:y] end"
        # Act
        spans = harness.spans_from_redacted(original, redacted)
        # Assert
        self.assertEqual([original[s:e] for s, e in spans], [VALUE, f"tok-{VALUE}"])

    def test_partly_redacted_value_counts_as_missed(self):
        # Arrange
        c = case("c1", "s1", 0, f"pw {VALUE} here", [VALUE])
        half = [(3, 3 + len(VALUE) // 2)]
        # Act
        caught, over = harness.judge(c, half)
        # Assert
        self.assertEqual((caught, over), ([False], 0))

    def test_value_left_in_clear_once_counts_as_missed(self):
        # Arrange
        c = case("c1", "s1", 0, f"pw {VALUE} again {VALUE}", [VALUE])
        # Act
        caught, _ = harness.judge(c, [(3, 3 + len(VALUE))])
        # Assert
        self.assertEqual(caught, [False])

    def test_redaction_outside_the_truth_counts_over_redacted_words(self):
        # Arrange
        c = case("c1", "s1", 0, f"pw {VALUE} and TC_123_v2", [VALUE])
        start = c["text"].index("TC_")
        # Act
        caught, over = harness.judge(c, [(3, 3 + len(VALUE)), (start, len(c["text"]))])
        # Assert
        self.assertEqual((caught, over), ([True], 1))


class ArmTests(unittest.TestCase):
    def test_learned_value_is_redacted_later_in_its_session_only(self):
        # Arrange
        cases = [case("a0", "s1", 0, f"DB_PASSWORD={VALUE}", [VALUE]),
                 case("a1", "s1", 1, f"3:{VALUE};", [VALUE]),
                 case("b0", "s2", 0, f"3:{VALUE};", [VALUE])]
        # Act
        results = run(cases, {"rules": "rules", "learn": True})
        # Assert
        self.assertEqual([harness.judge(c, results[c["id"]][0])[0] for c in cases], [[True], [True], [False]])

    def test_file_is_scored_only_by_the_files_arm_and_teaches_its_values(self):
        # Arrange
        cases = [case("f0", "s1", 0, json.dumps({"body": f"| User | Password |\n|---|---|\n| u1 | {VALUE} |"}),
                      [VALUE], file=True),
                 case("o1", "s1", 1, f"3:**{VALUE}**;", [VALUE])]
        # Act
        plain = run(cases, {"rules": "rules"})
        files = run(cases, {"rules": "rules", "files": True})
        # Assert
        self.assertNotIn("f0", plain)
        self.assertEqual(harness.judge(cases[1], plain["o1"][0])[0], [False])
        self.assertEqual(harness.judge(cases[1], files["o1"][0])[0], [True])


class LaterArmTests(unittest.TestCase):
    def test_read_output_is_redacted_only_in_the_arm_scope(self):
        # Arrange
        text = f"| User | Password |\n|---|---|\n| u1 | {VALUE} |"
        outside = dict(case("r1", "s1", 0, text, [VALUE]), tool="Read", outside_write=True, in_git=False)
        repo = dict(case("r2", "s2", 0, text, [VALUE]), tool="Read", outside_write=False, in_git=True)
        # Act
        today = run([outside, repo], {"rules": "rules"})
        arm = run([outside, repo], {"rules": "rules", "read": "outside-writes"})
        # Assert
        self.assertEqual((today["r1"][0], today["r2"][0]), ([], []))
        self.assertEqual((harness.judge(outside, arm["r1"][0])[0], arm["r2"][0]), ([True], []))

    def test_learned_value_is_found_encoded_and_wrapped(self):
        # Arrange
        odd = "Kes" + "ä2025<>xy"
        encoded = urllib.parse.quote(odd, safe="")
        long = "Ab3" + "x" * 30 + "Yz9"
        cases = [case("e0", "s1", 0, f"APP_PASSWORD={odd}\nAPI_TOKEN={long}", [odd, long]),
                 case("e1", "s1", 1, f"callback?pw={encoded}", [encoded]),
                 case("e2", "s1", 2, f"key:\n  {long[:20]}\n  {long[20:]}", [long[:20], long[20:]])]
        # Act
        results = run(cases, {"rules": "rules", "learn": True, "encodings": True})
        # Assert
        self.assertEqual([harness.judge(c, results[c["id"]][0])[0] for c in cases[1:]], [[True], [True, True]])

    def test_bare_value_is_redacted_after_a_secret_named_variable_only(self):
        # Act
        named = harness.bare_values(leaks, "pwsh -c '$env:DB_PASSWORD'", f"{VALUE}\n")
        folder = harness.bare_values(leaks, "echo $PWD", "/home/user/src\n")
        path = harness.bare_values(leaks, "echo $TOKEN_FILE", "run-secrets-token\n")
        # Assert
        self.assertEqual((named, folder, path), ([(0, len(VALUE))], [], []))

    def test_json_pair_redacts_the_value_beside_a_secret_name(self):
        # Arrange
        text = json.dumps({"Parameter": {"Name": "/app/db-password", "Type": "SecureString", "Value": VALUE}})
        short = json.dumps([{"name": "PASSWORD_MIN_LENGTH", "value": "123456"}])
        # Act
        found = [text[a:b] for a, b in harness.name_value_pairs(leaks, text)]
        # Assert
        self.assertEqual((found, harness.name_value_pairs(leaks, short)), ([VALUE], []))

    def test_personal_data_skips_test_domains(self):
        # Arrange
        text = "a.b@example.net, first.last@example.com, ci@builds.test, +44 7700 900123"
        # Act
        found = [text[a:b] for a, b in harness.personal_data(text)]
        # Assert
        self.assertEqual(found, ["a.b@example.net", "+44 7700 900123"])

    def test_password_hash_shapes_are_found_and_shell_dollars_are_not(self):
        # Arrange
        bcrypt = "$2b$12$" + "a" * 53
        # Act
        found = harness.password_hashes(f"hash {bcrypt}\necho $1$2 $@ ${{PASSWORD}}")
        # Assert
        self.assertEqual(found, [(5, 5 + len(bcrypt))])


@unittest.skipUnless(sys.platform == "darwin", "the real hook keeps learned values in the macOS keychain")
class RealHookTests(unittest.TestCase):
    """The real mode runs scripts/guard.py itself, learned values in a throwaway keychain."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="guard-bench-test-")
        self.keychain = os.path.join(self.work, "t.keychain-db")
        harness._throwaway_keychain(self.keychain)
        self.guard, _, self.leaks = harness._hook()
        self.cases = [case("a0", "s1", 0, f"DB_PASSWORD={VALUE}", [VALUE]),
                      case("a1", "s1", 1, f"3:**{VALUE}**;", [VALUE])]

    def tearDown(self):
        subprocess.run(["/usr/bin/security", "delete-keychain", self.keychain], capture_output=True)
        shutil.rmtree(self.work, ignore_errors=True)

    def test_learning_arm_redacts_the_later_form(self):
        # Act
        results = harness.run_real(self.guard, self.leaks, self.cases, {}, {"learn": True}, self.keychain, self.work)
        # Assert
        self.assertEqual(harness.judge(self.cases[1], results["a1"][0])[0], [True])

    def test_arms_off_leave_the_later_form(self):
        # Act
        results = harness.run_real(self.guard, self.leaks, self.cases, {}, {}, self.keychain, self.work)
        # Assert
        self.assertEqual(harness.judge(self.cases[1], results["a1"][0])[0], [False])


def transcript_rows(test, *rows):
    folder = tempfile.mkdtemp(prefix="guard-bench-test-")
    test.addCleanup(shutil.rmtree, folder, True)
    path = os.path.join(folder, "t.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(row) + "\n" for row in rows)
    return path


def bash_rows(tool_id, command, stdout):
    return ({"type": "assistant", "sessionId": "s1", "cwd": "/r", "message": {"content": [
                {"type": "tool_use", "id": tool_id, "name": "Bash", "input": {"command": command}}]}},
            {"type": "user", "sessionId": "s1", "cwd": "/r", "toolUseResult": {"stdout": stdout, "stderr": ""},
             "message": {"content": [{"type": "tool_result", "tool_use_id": tool_id, "content": stdout}]}})


class ReplayTests(unittest.TestCase):
    def test_each_tool_result_is_paired_with_its_call(self):
        # Arrange
        orphan = {"type": "user", "sessionId": "s1", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "t9", "content": "no call"}]}}
        path = transcript_rows(self, *bash_rows("t1", "echo hi", "hi"), orphan)
        # Act
        events = list(harness._transcript_calls(path))
        # Assert
        self.assertEqual(events, [{"tool_name": "Bash", "tool_input": {"command": "echo hi"},
                                   "tool_response": {"stdout": "hi", "stderr": ""}, "session_id": "s1", "cwd": "/r"}])

    def test_replay_writes_and_prints_counts_never_values(self):
        # Arrange
        email = "jane.doe@" + "mail.invalid"
        path = transcript_rows(self, *bash_rows("t1", "cat notes", f"DB_PASSWORD={VALUE}\n{email}"),
                               *bash_rows("t2", "awk x notes", f"3:**{VALUE}**;"))
        out = os.path.join(os.path.dirname(path), "replay.json")
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            # Act
            harness.main(["replay", "--out", out, "--runs", "1", path])
        # Assert
        written = open(out, encoding="utf-8").read()
        hit = json.loads(written)["outputs_hit"]
        self.assertEqual(([v for v in (VALUE, email) if v in written + printed.getvalue()], hit.get("email")), ([], 1))


class BarTests(unittest.TestCase):
    @staticmethod
    def arm(caught, negatives, p95):
        return {"recall": {"leak": {"caught": caught, "of": 10}}, "sources": {"wiki": f"{caught}/10"},
                "negatives": {"ids": negatives}, "added_ms": {"all": {"p95": p95}}}

    def test_arm_passes_only_within_every_limit(self):
        # Arrange
        base = self.arm(1, ["n1", "n2"], 0.0)
        # Act
        results = [harness.verdict(base, self.arm(*a), "leak")["passes"]
                   for a in ((4, ["n1", "n3", "n4"], 50.0), (4, ["n3", "n4", "n5"], 50.0), (4, ["n1"], 101.0),
                             (1, ["n1"], 0.0), (0, ["n1"], 0.0))]
        # Assert
        self.assertEqual(results, [True, False, False, False, False])

    def test_latency_counts_only_the_timed_sample(self):
        # Arrange
        cases = [case("a", "s1", 0, "plain text"), case("b", "s2", 0, "more text")]
        results = {"a": ([], 5.0), "b": ([], 900.0)}
        # Act
        lat = harness.summarise(cases, results, timed={"a"})["added_ms"]["all"]
        # Assert
        self.assertEqual((lat["n"], lat["p95"]), (1, 5.0))

    def test_identifier_shapes_are_told_from_passwords(self):
        # Arrange
        names = ["svc-build-07", "TC_123_noToken_v2", "app/db-password-v3", "PasswordPolicyMinLengthV2"]
        values = ["Talvi" + "1234!ab", "aB3dE5" + "fG7h", VALUE]
        # Act
        found = [bool(harness.IDENTIFIER.fullmatch(v)) for v in names + values]
        # Assert
        self.assertEqual(found, [True] * len(names) + [False] * len(values))


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.requests.append(body)
                text = body["messages"][1]["content"]
                found = [{"value": VALUE, "kind": "password"}] if VALUE in text else []
                found.append({"value": "not-in-the-text-at-all", "kind": "token"})
                reply = {"choices": [{"message": {"content": json.dumps({"findings": found})}}]}
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()

    def test_long_output_goes_in_chunks_with_the_schema(self):
        # Arrange
        text = ("filler line\n" * 1000) + f"pw {VALUE}\n"
        # Act
        values, _, error = harness.ask_model(self.url, text)
        # Assert
        self.assertIsNone(error)
        self.assertGreater(len(self.requests), 1)
        self.assertTrue(all(r["response_format"]["json_schema"]["schema"] == harness.SCHEMA for r in self.requests))
        self.assertIn(VALUE, values)

    def test_value_the_model_made_up_redacts_nothing(self):
        # Arrange
        c = case("c1", "s1", 0, "nothing secret here")
        llm = {"m": {"c1": {"values": ["not-in-the-text-at-all"], "ms": 5.0}}}
        zero = {"c1": 0.0}
        # Act
        results = harness.score_arm([c], {"rules": "rules", "llm": "m"}, {"rules": {"c1": []}},
                                    {"rules": zero, "base": zero}, llm)
        # Assert
        self.assertEqual(results["c1"][0], [])
        self.assertAlmostEqual(results["c1"][1], 5.0, delta=1.0)

    def test_llm_command_refuses_server_off_this_machine(self):
        # Act / Assert
        with self.assertRaises(SystemExit):
            harness.main(["llm", "--corpus", os.devnull, "--name", "m", "--url", "http://192.0.2.1:8080", "--out", "x"])


class CorpusTests(unittest.TestCase):
    def test_same_seed_gives_same_corpus(self):
        # Act
        first, again, other = corpus.build(7), corpus.build(7), corpus.build(8)
        # Assert
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)

    def test_personal_data_stays_in_reserved_ranges(self):
        # Arrange
        values = [t["value"] for c in corpus.build(7) for t in c["truths"] if t["kind"] == "pii"]
        # Act
        ids = [v for v in values if leaks.HETU.fullmatch(v)]
        mails = [v for v in values if "@" in v]
        # Assert
        self.assertTrue(ids and mails)
        self.assertTrue(all(900 <= int(leaks.HETU.fullmatch(v).group(4)) <= 999 for v in ids))
        self.assertTrue(all(leaks._hetu_valid(leaks.HETU.fullmatch(v)) for v in ids))
        self.assertTrue(all(re.search(r"@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|example|invalid|test)$", v) for v in mails))


class SecretJudgeBenchTests(unittest.TestCase):
    def test_match_is_labelled_by_its_case_truths(self):
        # Arrange: a password-shaped value that is the case's true secret, and a note under a secret's name
        note = "Two accounts, " + "see wiki"
        cases = [case(1, 1, 0, "DB_PASSWORD" + f'="{VALUE}"', truths=[VALUE]),
                 case(2, 2, 0, "- Credentials" + f': "{note}"')]
        # Act
        rows = secret_judge_bench.candidates(json.dumps(c) for c in cases)
        # Assert
        corpus_rows = [(r["value"], r["secret"]) for r in rows if r["source"] == "corpus"]
        self.assertEqual((corpus_rows, {r["source"] for r in rows}),
                         ([(VALUE, True), (note, False)], {"corpus", "hand", "held"}))


if __name__ == "__main__":
    unittest.main()
