"""Web interface for File Vault: encrypt, decrypt, password check and history."""
import io, sqlite3
from datetime import datetime
from flask import Flask, render_template_string, request, send_file
from werkzeug.utils import secure_filename
from vault import encrypt, decrypt

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=5 * 1024 * 1024, DB="history.db")

PAGE = """<!doctype html><title>File Vault</title>
<style>body{font-family:sans-serif;max-width:640px;margin:24px auto}input,button{display:block;margin:10px 0;padding:8px}
td,th{border:1px solid #ccc;padding:6px}table{border-collapse:collapse;width:100%}.msg{background:#eef;padding:10px}</style>
<h1>File Vault</h1>{% if msg %}<p class=msg>{{msg}}</p>{% endif %}
<form method=post enctype=multipart/form-data>
<input type=file name=file><input type=password name=password placeholder=Password>
<button name=action value=encrypt>Encrypt</button><button name=action value=decrypt>Decrypt</button></form>
<h2>History</h2><table><tr><th>Time<th>Action<th>File<th>Result</tr>
{% for r in rows %}<tr>{% for c in r %}<td>{{c}}</td>{% endfor %}</tr>{% endfor %}</table>"""

def strength(p):
    score = sum([len(p) >= 8, any(c.isupper() for c in p), any(c.isdigit() for c in p), any(not c.isalnum() for c in p)])
    return "Strong" if score == 4 else "Medium" if score >= 2 else "Weak"

def history(row=None):
    db = sqlite3.connect(app.config["DB"])
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS history(time, action, file, result)")
        if row:
            db.execute("INSERT INTO history VALUES (?,?,?,?)", (datetime.now().strftime("%H:%M:%S"), *row))
    rows = db.execute("SELECT * FROM history ORDER BY rowid DESC LIMIT 10").fetchall()
    db.close()
    return rows

def page(msg="", code=200):
    return render_template_string(PAGE, msg=msg, rows=history()), code

@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "GET":
        return page()
    f, password = request.files.get("file"), request.form.get("password", "")
    action = request.form.get("action")
    if not f or not f.filename:
        return page("Please choose a file", 400)
    if not password:
        return page("Please enter a password", 400)
    if action not in ("encrypt", "decrypt"):
        return page("Unknown action", 400)
    name, data = secure_filename(f.filename) or "file", f.read()
    if action == "encrypt" and strength(password) == "Weak":
        history((action, name, "Weak password"))
        return page("Password is too weak: use 8+ characters with capitals, numbers or symbols", 400)
    try:
        out = encrypt(data, password) if action == "encrypt" else decrypt(data, password)
    except ValueError as error:
        history((action, name, "Failed"))
        return page(str(error), 400)
    history((action, name, "OK"))
    target = name + ".enc" if action == "encrypt" else name.removesuffix(".enc")
    return send_file(io.BytesIO(out), as_attachment=True, download_name=target)

@app.errorhandler(413)
def too_large(_):
    return page("File is larger than 5 MB", 413)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
