import unittest

from sentinel.triage.terms import MAX_TERMS, Matcher, extract


def kinds(q):
    return [(t.kind, t.value) for t in extract(q).terms]


class ExtractTests(unittest.TestCase):
    def test_file_name_and_stop_words(self):
        self.assertEqual(kinds("Is chrome_update.exe safe?"), [("filename", "chrome_update.exe")])

    def test_ip_prefix_with_wildcards_and_full_ip(self):
        self.assertEqual(kinds("What is connecting to 185.x.x.x?"), [("ip_prefix", "185.")])
        self.assertEqual(kinds("185.220.*"), [("ip_prefix", "185.220.")])
        self.assertEqual(kinds("who is 203.0.113.10"), [("ip", "203.0.113.10")])
        self.assertNotIn("ip", [k for k, _ in kinds("999.1.1.1 nonsense")])  # not an address

    def test_every_documented_kind(self):
        h = "ab" * 32
        got = dict(kinds(f'look at "C:\\Users\\me\\My Files\\a.exe" HKCU\\Software\\Run\\evil {h} evil.example.com port 4444 svchost'))
        self.assertEqual(got["path"], "C:\\Users\\me\\My Files\\a.exe")
        self.assertEqual(got["registry"], "HKCU\\Software\\Run\\evil")
        self.assertEqual(got["sha256"], h)
        self.assertEqual(got["domain"], "evil.example.com")
        self.assertEqual(got["number"], "4444")
        self.assertEqual(got["word"], "svchost")

    def test_hash_lengths(self):
        self.assertEqual(kinds("a" * 40)[0][0], "sha1")
        self.assertEqual(kinds("a" * 32)[0][0], "md5")

    def test_quoted_phrase_and_classified_quote(self):
        self.assertEqual(kinds('"weird updater thing"'), [("phrase", "weird updater thing")])
        self.assertEqual(kinds('"evil.exe"'), [("filename", "evil.exe")])

    def test_only_common_words_yield_nothing(self):
        self.assertEqual(kinds("is it safe? what is this?"), [])

    def test_term_cap_is_reported(self):
        q = " ".join(f"word{i}abc" for i in range(MAX_TERMS + 5))
        ex = extract(q)
        self.assertEqual(len(ex.terms), MAX_TERMS)
        self.assertEqual(ex.dropped, 5)

    def test_extraction_is_deterministic(self):
        q = 'Does "x y" talk to 185.x.x.x via evil.exe on port 443?'
        self.assertEqual(extract(q), extract(q))


class MatcherTests(unittest.TestCase):
    def test_indicator_in_question_rejects_word_only_hits(self):
        m = Matcher(extract("chrome_update.exe in downloads").terms)
        self.assertEqual(m.match({"name": "downloads.txt"})[0], 0)
        score, matched, where = m.match({"name": "chrome_update.exe"})
        self.assertGreater(score, 0)
        self.assertEqual([t.kind for t in matched], ["filename"])

    def test_words_alone_match_and_rank_by_count(self):
        m = Matcher(extract("svchost update").terms)
        one, two = m.match({"name": "svchost.exe"})[0], m.match({"name": "svchost update helper"})[0]
        self.assertEqual((one, two), (1, 2))

    def test_ip_boundaries(self):
        m = Matcher(extract("203.0.113.10").terms)
        self.assertGreater(m.match({"ra": "203.0.113.10"})[0], 0)
        self.assertEqual(m.match({"ra": "203.0.113.100"})[0], 0)
        self.assertEqual(m.match({"ra": "1203.0.113.10"})[0], 0)

    def test_prefix_matches_remote_addresses(self):
        m = Matcher(extract("185.x.x.x").terms)
        self.assertGreater(m.match({"ra": "185.220.1.2"})[0], 0)
        self.assertEqual(m.match({"ra": "18.5.1.2"})[0], 0)

    def test_path_match_normalises_case_and_slashes(self):
        m = Matcher(extract("C:\\Users\\Me\\a.exe").terms)
        self.assertGreater(m.match({"path": "c:/users/me/A.EXE"})[0], 0)

    def test_number_is_whole_token(self):
        m = Matcher(extract("4444").terms)
        self.assertGreater(m.match({"rp": 4444})[0], 0)
        self.assertEqual(m.match({"rp": 44445})[0], 0)


if __name__ == "__main__":
    unittest.main()
