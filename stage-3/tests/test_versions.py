"""Version grammars and orders of the four ecosystems (stage 2, "Versions")."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure_service.versions import key  # noqa: E402


def older(e, a, b):
    ka, kb = key(e, a), key(e, b)
    assert ka is not None and kb is not None, (e, a, b)
    return ka < kb


class Orders(unittest.TestCase):
    def chain(self, e, versions):
        for a, b in zip(versions, versions[1:]):
            self.assertTrue(older(e, a, b), (e, a, b))

    def test_plain(self):
        self.chain("plain", ["0.0.0", "1.9.0", "1.10.0", "2.0.0"])

    def test_wren(self):
        # spec: a numeric identifier is newer than an alphanumeric one
        self.chain("wren", ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta",
                            "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-1",
                            "1.0.0", "1.0.1-0", "1.0.1"])
        self.assertEqual(key("wren", "1.0.0+a"), key("wren", "1.0.0+b.2"))
        self.assertEqual(key("wren", "1.0.0-rc.1+x"), key("wren", "1.0.0-rc.1"))

    def test_heron(self):
        self.chain("heron", ["1.0.dev0", "1.0a1", "1.0a2", "1.0b2", "1.0rc1", "1.0", "1.0.post1",
                             "1.0.post2", "1.0.1", "9.0", "1!0.1"])
        self.assertEqual(key("heron", "2.0"), key("heron", "2.0.0"))
        self.assertEqual(key("heron", "0!2"), key("heron", "2.0.0.0.0"))

    def test_crane(self):
        self.chain("crane", ["1.0~rc1-1", "1.0-1", "1.0-2", "1.2~", "1.2", "1.2a", "1.2.", "1.2+",
                             "1.10+dfsg.1", "2:0.9~rc1-1"])
        self.assertEqual(key("crane", "1.0-1"), key("crane", "0:1.0-1"))
        self.assertEqual(key("crane", "1.2"), key("crane", "1.2-0"))
        self.assertEqual(key("crane", "01.2"), key("crane", "1.2"))
        self.assertTrue(older("crane", "1.2A", "1.2a"))

    def test_invalid(self):
        for e, bad in [("plain", "1.0"), ("plain", "01.0.0"), ("wren", "1.0.0-01"),
                       ("wren", "1.0"), ("wren", "1.0.0-"), ("wren", "1.0.0+"),
                       ("wren", "1.0.0-a..b"), ("heron", "1.2.3.4.5.6"), ("heron", "1.0a"),
                       ("heron", "1.0-1"), ("heron", "01.0"), ("heron", "1.0.post"),
                       ("heron", "1.0rc1.post1"), ("heron", "1.0.rc1"), ("crane", "a1"),
                       ("crane", "1.2-"), ("crane", "1-2-3"), ("crane", "1234567890"),
                       ("crane", "01:1.0"), ("crane", "1.0-1_2"), ("crane", "1" * 65),
                       ("pip", "1.0.0"), ("wren", "１.0.0")]:
            self.assertIsNone(key(e, bad), (e, bad))
        for e, good in [("wren", "1.0.0-0"), ("wren", "1.4.0-rc.2+exp.7"),
                        ("crane", "1.0-1.2+3~x"), ("heron", "1!2.3.4.5.6rc0"),
                        ("crane", "0001.2"), ("heron", "3.1.dev0"), ("crane", "1" * 9)]:
            self.assertIsNotNone(key(e, good), (e, good))



class Corpus(unittest.TestCase):
    """The spec judge's corpus (notes/probes/stage2_corpus.py), when the repo has it."""

    def test_corpus(self):
        here = os.path.dirname(os.path.abspath(__file__))
        probes = os.path.join(here, "..", "..", "notes", "probes")
        if not os.path.isfile(os.path.join(probes, "stage2_corpus.py")):
            self.skipTest("corpus not in this checkout")
        sys.path.insert(0, probes)
        import stage2_corpus as c  # pylint: disable=import-outside-toplevel
        for e, texts in c.VALID.items():
            for v in texts:
                self.assertIsNotNone(key(e, v), (e, v))
        for e, texts in c.INVALID.items():
            for v in texts:
                self.assertIsNone(key(e, v), (e, v))
        for e, texts in c.ORDERED.items():
            for a, b in zip(texts, texts[1:]):
                self.assertTrue(older(e, a, b), (e, a, b))
        for e, pairs in c.SAME.items():
            for a, b in pairs:
                self.assertEqual(key(e, a), key(e, b), (e, a, b))


if __name__ == "__main__":
    unittest.main()
