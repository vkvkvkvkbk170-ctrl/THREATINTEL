"""
ai_routes.py - Flask blueprint for the THREATINTEL AI features.

Endpoints:
  GET  /ai/health    quick check that the AI routes are registered
  POST /ai/summary   body: {"scan": {...}, "page_text": "..."}
  POST /ai/chat      body: {"question": "...", "scan": {...}, "page_text": "..."}
"""

from flask import Blueprint, jsonify, request

import ai_helper

ai_bp = Blueprint("ai", __name__, url_prefix="/ai")


@ai_bp.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "ai_enabled": ai_helper.ollama_available(),
                    "model": ai_helper.MODEL})


@ai_bp.route("/summary", methods=["POST"])
def summary():
    data = request.get_json(silent=True) or {}
    return jsonify(ai_helper.ai_summary(data.get("scan", {}), data.get("page_text", "")))


@ai_bp.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(silent=True) or {}
    return jsonify(ai_helper.ai_chat(
        data.get("question", ""), data.get("scan", {}), data.get("page_text", "")
    ))
