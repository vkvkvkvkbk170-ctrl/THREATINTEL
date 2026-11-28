# THREATINTEL

Local threat-detection website (Flask + SQLite). Static analysis only: nothing you scan is ever executed.

## Run in VS Code
1. Open this folder in VS Code (or double-click `OPEN_IN_VSCODE.bat` / `.command`).
2. Install the recommended extensions when prompted; the bundled `vscode-autopreview` opens the site automatically.
3. Or run `python run.py` in a terminal, then open the printed URL.

`run.py` creates a virtual environment, installs `requirements.txt`, creates `.env` and a SECRET_KEY.

## Optional engines (edit `.env`)
VirusTotal (`VT_API_KEY`), Google Safe Browsing (`SAFE_BROWSING_API_KEY`), ClamAV, YARA. Without them the engine shows NOT_CONFIGURED and the verdict is UNKNOWN, never CLEAN.

## Tests
`python -m unittest discover -s tests -t .`

## Email Analyzer (new)
Open **Email Analyzer** in the sidebar and paste a suspicious email (Gmail: three dots, Show original, Copy to clipboard).
It checks SPF/DKIM/DMARC, From / Reply-To mismatches, hidden link destinations, risky attachments, sender domain age and scam wording
(fees, referral/commission, OTP requests, WhatsApp redirection). Nothing is opened or downloaded. Results are never reported as CLEAN:
a pass only means no threat was found, not that the sender is genuine. Existing databases upgrade automatically (schema v2).

## First run, API keys and domain lookups
**First run (needs internet once).** `python run.py` creates `.venv`, installs the libraries, creates `.env` and starts the site. It checks the connection first and tells you plainly if you are offline.
Fully offline? On a connected computer run `pip download -r requirements.txt -d wheels`, copy the `wheels` folder next to `run.py`, and run it again.

**API keys (optional).** Open `.env` and paste the keys after `VT_API_KEY=` (VirusTotal, free) and `SAFE_BROWSING_API_KEY=` (Google). Restart THREATINTEL, then open
*Threat Intelligence* and press Test on each engine. Without keys those engines show NOT_CONFIGURED and the built-in checks still run. The launcher lists any missing keys when it starts.

**Domain age.** The lookup now tries rdap.org, then the registry's own RDAP server (.com/.net), then classic WHOIS, and caches answers for an hour.
"Not available" appears only when all of them fail, and the note names which ones failed.
