#!/usr/bin/env python3
"""THREATINTEL launcher. Works on Windows, macOS and Linux, and needs nothing but Python 3.10+.

    python run.py                 first run: creates .venv, installs libraries, writes .env, starts the site
    python run.py --no-browser    same, but does not open your normal browser (VS Code shows the site instead)

Options:  --port N   --skip-install   --no-venv   --check
"""
import argparse
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / ".venv"
ENV_FILE = ROOT / ".env"
ENV_EXAMPLE = ROOT / ".env.example"
CHART_FILE = ROOT / "static" / "vendor" / "chart.umd.js"
CHART_URL = "https://cdn.jsdelivr.net/npm/chart.js@4.4.6/dist/chart.umd.js"

# import name -> pip name
REQUIRED = {"flask": "Flask", "dotenv": "python-dotenv", "requests": "requests", "reportlab": "reportlab"}


def say(text=""):
    print(text, flush=True)


def venv_python():
    return VENV_DIR / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def read_env_value(name, default=""):
    if not ENV_FILE.is_file():
        return default
    for line in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'") or default
    return default


def ensure_folders_and_env():
    for folder in ("data", "uploads", "reports", "static/vendor"):
        (ROOT / folder).mkdir(parents=True, exist_ok=True)
    if not ENV_FILE.exists():
        template = ENV_EXAMPLE.read_text(encoding="utf-8") if ENV_EXAMPLE.exists() else "SECRET_KEY=\nPORT=5000\n"
        ENV_FILE.write_text(template, encoding="utf-8")
        say("  Created .env (your settings file).")
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    changed = False
    for i, line in enumerate(lines):
        if line.strip() == "SECRET_KEY=" or line.strip().lower() in ("secret_key=change-me", "secret_key=changeme"):
            lines[i] = "SECRET_KEY=" + secrets.token_hex(32)
            changed = True
    if not any(l.strip().startswith("SECRET_KEY=") for l in lines):
        lines.append("SECRET_KEY=" + secrets.token_hex(32))
        changed = True
    if changed:
        ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        say("  Generated a private SECRET_KEY in .env.")


def is_up(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/dashboard/stats", timeout=1.5) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def missing_libraries():
    import importlib.util
    return [pip for mod, pip in REQUIRED.items() if importlib.util.find_spec(mod) is None]


def pip_install(*args):
    return subprocess.call([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", *args])


def internet_ok():
    try:
        with urllib.request.urlopen("https://pypi.org/simple/flask/", timeout=6):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        return False


def install_libraries(missing):
    say(f"  Installing libraries: {', '.join(missing)}")
    wheels = ROOT / "wheels"
    if wheels.is_dir() and any(wheels.glob("*.whl")):
        say("  Found a 'wheels' folder: installing from it (no internet needed)...")
        code = pip_install("--no-index", "--find-links", str(wheels), "-r", str(ROOT / "requirements.txt"))
        if code == 0:
            return True
        say("  The wheels folder did not have everything. Trying the internet instead...")
    if not internet_ok():
        say("")
        say("  No internet connection was detected, and the libraries are not installed yet.")
        say("  Connect to the internet once and run this again. It is only needed for the first run.")
        say("  Offline option: on a connected computer run  pip download -r requirements.txt -d wheels")
        say("  then copy the 'wheels' folder next to run.py here and run this again.")
        return False
    say("  This happens once and takes about a minute. Please wait...")
    code = pip_install("-r", str(ROOT / "requirements.txt"))
    if code != 0:
        say("")
        say("  Could not install the libraries. Check your internet connection and run this again.")
        say("  You can also install them yourself:  pip install -r requirements.txt")
        return False
    optional = ROOT / "requirements-optional.txt"
    if optional.exists():
        pip_install("-r", str(optional), "--quiet")      # allowed to fail: THREATINTEL works without them
    return True


def fetch_chart_js():
    if CHART_FILE.exists():
        return
    try:
        with urllib.request.urlopen(CHART_URL, timeout=10) as resp:
            data = resp.read()
        if len(data) > 50_000:
            CHART_FILE.write_bytes(data)
            say("  Downloaded Chart.js for the dashboard charts.")
    except (urllib.error.URLError, OSError, ValueError):
        say("  Chart.js was not downloaded (no internet). The dashboard uses simple bar charts instead.")


def hint_missing_keys():
    wanted = [("VT_API_KEY", "VirusTotal", "https://www.virustotal.com (profile -> API key)"),
              ("SAFE_BROWSING_API_KEY", "Google Safe Browsing", "Google Cloud console (Safe Browsing API)")]
    missing = [(n, u) for k, n, u in wanted if not read_env_value(k)]
    if missing:
        say("  Optional API keys not set (the app still works with its built-in checks):")
        for name, where in missing:
            say(f"    - {name}: get a free key at {where}, then paste it into the .env file")
        say("    After editing .env, stop and start THREATINTEL again.")


def announce_when_ready(port):
    def wait():
        for _ in range(120):
            if is_up(port):
                say(f"\n  THREATINTEL_READY http://127.0.0.1:{port}\n")
                return
            time.sleep(0.5)
    threading.Thread(target=wait, daemon=True).start()


def main():
    parser = argparse.ArgumentParser(description="Start THREATINTEL")
    parser.add_argument("--no-browser", action="store_true", help="do not open the normal web browser")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--skip-install", action="store_true")
    parser.add_argument("--no-venv", action="store_true", help="use the current Python instead of .venv")
    parser.add_argument("--check", action="store_true", help="check the setup and exit")
    args = parser.parse_args()

    if sys.version_info < (3, 10):
        say(f"  THREATINTEL needs Python 3.10 or newer. You have {sys.version.split()[0]}. Get it at https://www.python.org/downloads/")
        return 1

    say("\n  THREATINTEL launcher")
    ensure_folders_and_env()
    port = args.port or int(read_env_value("PORT", "5000") or 5000)
    url = f"http://127.0.0.1:{port}"

    if is_up(port):
        say(f"  THREATINTEL is already running at {url}")
        say(f"  THREATINTEL_READY {url}")
        if not args.no_browser:
            import webbrowser
            webbrowser.open(url)
        return 0

    in_venv = sys.prefix != sys.base_prefix
    if not args.no_venv and not in_venv:
        if not venv_python().exists():
            say("  Creating the private Python environment (.venv)...")
            import venv
            venv.EnvBuilder(with_pip=True, clear=False).create(str(VENV_DIR))
        child = [str(venv_python()), str(Path(__file__).resolve()), "--no-venv", *sys.argv[1:]]
        return subprocess.call(child, cwd=str(ROOT))

    missing = missing_libraries()
    if missing and not args.skip_install:
        if not install_libraries(missing):
            return 1
        missing = missing_libraries()
    if missing:
        say(f"  Missing libraries: {', '.join(missing)}. Run:  pip install -r requirements.txt")
        return 1
    if args.check:
        say("  Setup is complete.")
        return 0

    fetch_chart_js()
    hint_missing_keys()
    os.environ["PORT"] = str(port)
    if args.no_browser:
        os.environ["THREATINTEL_NO_BROWSER"] = "1"
    sys.path.insert(0, str(ROOT))
    os.chdir(ROOT)
    from app import create_app, _open_browser

    application = create_app()
    say(f"  Starting THREATINTEL at {url}")
    say("  Press Ctrl+C (or close this terminal) to stop the website.")
    announce_when_ready(port)
    _open_browser(url)
    try:
        application.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)
    except OSError:
        for _ in range(10):                      # another launcher may have won the race a moment ago
            if is_up(port):
                say(f"\n  THREATINTEL is already running at {url}")
                say(f"  THREATINTEL_READY {url}")
                return 0
            time.sleep(0.5)
        say(f"\n  Port {port} is busy. Change PORT in the .env file, or close the other program using it.")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        say("\n  Stopped.")
