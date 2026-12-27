"""Drive the running web app in a real browser and save screenshots."""
import os
from playwright.sync_api import sync_playwright

os.makedirs("screenshots", exist_ok=True)
open("demo.txt", "w").write("My confidential notes\n")

with sync_playwright() as p:
    page = p.chromium.launch().new_page(viewport={"width": 800, "height": 700})
    page.goto("http://127.0.0.1:5000")
    shot = lambda name: page.screenshot(path=f"screenshots/{name}.png", full_page=True)
    def submit(file, password, action):
        page.set_input_files("input[type=file]", file)
        page.fill("input[type=password]", password)
        page.click(f"button[value={action}]")
        page.wait_for_load_state()
    shot("1_home")
    submit("demo.txt", "abc", "encrypt")
    shot("2_weak_password")
    with page.expect_download() as d:
        submit("demo.txt", "Demo@Pass123", "encrypt")
    d.value.save_as("demo.txt.enc")
    page.reload() if False else page.goto("http://127.0.0.1:5000")
    shot("3_encrypted")
    submit("demo.txt.enc", "wrong", "decrypt")
    shot("4_wrong_password")
    page.goto("http://127.0.0.1:5000")
    with page.expect_download() as d:
        submit("demo.txt.enc", "Demo@Pass123", "decrypt")
    page.goto("http://127.0.0.1:5000")
    shot("5_history")
print("Saved 5 screenshots")
