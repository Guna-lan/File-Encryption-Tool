import io, os, tempfile, unittest
from web import app, strength, history

GOOD = "Demo@Pass123"

class WebTests(unittest.TestCase):
    def setUp(self):
        app.config["DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
        self.client = app.test_client()

    def send(self, action, data=b"hello", name="a.txt", password=GOOD):
        return self.client.post("/", data={"action": action, "password": password, "file": (io.BytesIO(data), name)})

    def test_home_page_loads(self):
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_round_trip(self):
        locked = self.send("encrypt").data
        self.assertEqual(self.send("decrypt", locked, "a.txt.enc").data, b"hello")

    def test_wrong_password(self):
        locked = self.send("encrypt").data
        self.assertEqual(self.send("decrypt", locked, "a.txt.enc", "nope").status_code, 400)

    def test_weak_password_rejected(self):
        self.assertIn(b"too weak", self.send("encrypt", password="abc").data)

    def test_strength_levels(self):
        self.assertEqual([strength("abc"), strength("abcdefg1"), strength(GOOD)], ["Weak", "Medium", "Strong"])

    def test_missing_password(self):
        self.assertEqual(self.send("encrypt", password="").status_code, 400)

    def test_large_file_rejected(self):
        self.assertEqual(self.send("encrypt", b"0" * (6 * 1024 * 1024)).status_code, 413)

    def test_history_has_no_password(self):
        self.send("encrypt")
        self.assertNotIn(GOOD, str(history()))

if __name__ == "__main__":
    unittest.main(verbosity=2)
