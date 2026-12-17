import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from validate_detections import validate

GOOD = """# Test
## MITRE ATT&CK
T1110
## Splunk SPL
```spl
index=auth | stats count BY user
```
## False Positives
Scanners.
## Triage Steps
Check the user.
"""

class TestValidator(unittest.TestCase):
    def test_real_pack_is_valid(self):
        detections = Path(__file__).resolve().parent.parent / "detections"
        self.assertEqual(validate(detections), [])
        self.assertGreaterEqual(len(list(detections.glob("*.md"))), 6)

    def test_missing_section_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "bad.md").write_text("# Only a title\n")
            problems = validate(tmp)
            self.assertTrue(any("MITRE" in p for p in problems))

    def test_good_file_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "good.md").write_text(GOOD)
            self.assertEqual(validate(tmp), [])

if __name__ == "__main__":
    unittest.main()
