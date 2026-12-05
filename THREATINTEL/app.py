"""THREATINTEL - Flask application.

Start with:  python run.py   (or use the OPEN_IN_VSCODE launcher). Plain `python app.py` also works.
"""
import os
import sys
from pathlib import Path

if __name__ == "__main__" and sys.prefix == sys.base_prefix:
    root = Path(__file__).resolve().parent
    scripts = "Scripts" if os.name == "nt" else "bin"
    executable = "python.exe" if os.name == "nt" else "python"
    for environment in (".venv", "venv"):
        project_python = root / environment / scripts / executable
        if project_python.is_file():
            os.execv(str(project_python), [str(project_python), str(Path(__file__).resolve()), *sys.argv[1:]])

import logging
import secrets
import threading
import webbrowser

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from config import Config
from database import db as database
from scanner.common import purge_old_uploads
from security.extensions import CSRFError, csrf, limiter
from security.security_headers import add_security_headers
from utils.diagnostics import MODULES

log = logging.getLogger("threatintel")

FRIENDLY = {400: "The request was not valid.", 404: "That page does not exist.", 405: "That action is not allowed here.",
            413: "The file is larger than the upload limit.", 429: "Too many requests. Please wait a minute and try again."}


def create_app(overrides=None):
    app = Flask(__name__)
    from ai_routes import ai_bp
    app.register_blueprint(ai_bp)  # AI add-on
    app.config.from_object(Config)
    app.config["USER_AGENT"] = "THREATINTEL/1.0 (+defensive security tool)"
    if overrides:
        app.config.update(overrides)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = secrets.token_hex(32)          # works, but sessions reset on every start
        app.config["_EPHEMERAL_SECRET"] = True
    for key in ("UPLOAD_DIR", "REPORT_DIR", "DATA_DIR"):
        os.makedirs(app.config[key], exist_ok=True)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    csrf.init_app(app)
    limiter.init_app(app)
    database.init_db(app)
    app.teardown_appcontext(database.close_db)
    app.after_request(add_security_headers)

    from routes import bp
    app.register_blueprint(bp)

    @app.context_processor
    def inject_globals():
        return {"modules": MODULES, "version": app.config["APP_VERSION"], "app_name": app.config["APP_NAME"], "current_path": request.path}

    def fail(code, message):
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), code
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_error(_e):
        return fail(400, "The security token is missing or expired. Reload the page and try again.")

    @app.errorhandler(HTTPException)
    def http_error(error):
        return fail(error.code or 500, FRIENDLY.get(error.code, error.description or "Something went wrong."))

    @app.errorhandler(Exception)
    def unexpected(error):
        log.exception("Unhandled error")          # the traceback goes to the terminal only, never to the browser
        return fail(500, "Something went wrong on the server. The details were written to the terminal window.")

    with app.app_context():
        purge_old_uploads()
    return app


def _open_browser(url):
    if os.environ.get("THREATINTEL_NO_BROWSER") != "1":
        threading.Timer(1.5, webbrowser.open, args=(url,)).start()


if __name__ == "__main__":
    application = create_app()
    url = f"http://{Config.HOST}:{Config.PORT}"
    print("\n  THREATINTEL is starting...")
    print(f"  Open this address if the browser does not open by itself: {url}")
    print("  Press Ctrl+C in this window to stop the website.\n")
    _open_browser(url)
    try:
        application.run(host=Config.HOST, port=Config.PORT, debug=False, use_reloader=False)
    except OSError:
        print(f"\n  Port {Config.PORT} is already in use. THREATINTEL may already be running.")
        print(f"  Open {url} in your browser, or change PORT in the .env file.")
