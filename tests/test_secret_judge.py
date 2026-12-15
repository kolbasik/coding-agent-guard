"""The secret judge's own rules, without a model: what it refuses to load and what it never clears."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import secret_judge  # noqa: E402


def judge(answers, below=0.25):
    """A SecretJudge whose model answers (p_yes, mass) from a dict keyed by value, no model loaded."""
    j = secret_judge.SecretJudge.__new__(secret_judge.SecretJudge)
    j.below = below
    j.p_yes = lambda item: answers[item["value"]]
    return j


def item(value):
    return {"key": "Credentials", "value": value, "context": f"- Credentials: {value}"}


class LocalModelTests(unittest.TestCase):
    def test_url_cloud_name_and_missing_file_are_refused(self):
        # Arrange
        refused = ["http://127.0.0.1:8080/model.gguf", "https://example.com/model.gguf", "gemma4:cloud",
                   "qwen3.5:4b", os.path.join(tempfile.gettempdir(), "no-such-model.gguf")]
        # Act
        errors = []
        for path in refused:
            with self.assertRaises(ValueError) as err:
                secret_judge.local_model(path)
            errors.append(str(err.exception))
        # Assert
        self.assertTrue(all("local .gguf file" in e for e in errors))

    def test_gguf_file_on_this_machine_is_accepted(self):
        # Arrange
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "model.gguf")
            open(path, "wb").close()
            # Act
            result = secret_judge.local_model(path)
        # Assert
        self.assertEqual(result, path)


class ClearTests(unittest.TestCase):
    def test_only_sure_no_clears(self):
        # Arrange: sure no, unsure, yes, and a no that takes little of the model's answer
        j = judge({"sure no": (0.05, 0.99), "unsure": (0.4, 0.99), "yes": (0.9, 0.99), "odd answer": (0.05, 0.2)})
        # Act
        result = j.clear([item(v) for v in ("sure no", "unsure", "yes", "odd answer")])
        # Assert
        self.assertEqual(result, [True, False, False, False])

    def test_long_value_is_kept_without_asking(self):
        # Arrange
        j = judge({})   # any question would raise KeyError
        # Act
        result = j.clear([item("x" * (secret_judge.MAX_VALUE + 1))])
        # Assert
        self.assertEqual(result, [False])

    def test_items_past_the_cap_are_kept(self):
        # Arrange
        values = [f"note {i}" for i in range(secret_judge.MAX_ITEMS + 2)]
        j = judge({v: (0.01, 0.99) for v in values})
        # Act
        result = j.clear([item(v) for v in values])
        # Assert
        self.assertEqual(result, [True] * secret_judge.MAX_ITEMS + [False, False])


if __name__ == "__main__":
    unittest.main()
