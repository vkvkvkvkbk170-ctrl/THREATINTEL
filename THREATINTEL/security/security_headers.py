"""Secure HTTP headers added to every response.

frame-ancestors allows only this computer and the VS Code preview panel, so the site can be shown
inside VS Code (Simple Browser) but not framed by any other website. Camera and microphone stay blocked.
"""
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "connect-src 'self'; frame-ancestors 'self' vscode-webview: http://127.0.0.1:* http://localhost:*; "
       "base-uri 'self'; form-action 'self'; object-src 'none'")


def add_security_headers(response):
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if response.mimetype in ("application/json", "text/html"):
        response.headers["Cache-Control"] = "no-store"
    return response
