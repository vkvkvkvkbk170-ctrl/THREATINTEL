"""
llm_provider.py - Ollama-only AI helper for THREATINTEL (local, free, private).

Save this file as llm_provider.py next to app.py, then in app.py:
    from llm_provider import ask_ai
    answer = ask_ai("Explain this scan result: ...")

Settings in .env (all optional, these are the defaults):
    OLLAMA_URL=http://localhost:11434
    OLLAMA_MODEL=qwen2.5:0.5b            # fast model, tried first
    OLLAMA_FALLBACK_MODEL=llama3.2:1b    # tried if the fast model fails or times out
    OLLAMA_PRIMARY_TIMEOUT=20            # seconds for the fast model
    OLLAMA_TIMEOUT=60                    # seconds for the fallback model
    OLLAMA_KEEP_ALIVE=30m                # keeps the model in memory (biggest speed win)
    OLLAMA_NUM_CTX=2048                  # smaller context = faster on CPU
    LLM_MAX_TOKENS=200                   # shorter answers = faster

Command line:
    python llm_provider.py "What is a file hash?"
    python llm_provider.py -m gemma3:1b "What is a file hash?"   # one model only
    python llm_provider.py --models                              # models installed
    python llm_provider.py --warm                                # load model into memory
    python llm_provider.py --compare qwen2.5:0.5b gemma3:1b llama3.2:1b
"""

import argparse
import os
import re
import time

import requests
from dotenv import load_dotenv

load_dotenv()

SYSTEM_PROMPT = (
    "You are a cybersecurity assistant in a threat analysis website. "
    "Answer briefly and clearly for a beginner. Use only the data given. "
    "Never invent detections."
)


def _cfg():
    """Read settings each time so edits to .env apply after a restart."""
    return {
        "url": os.getenv("OLLAMA_URL", "http://localhost:11434"),
        "model": os.getenv("OLLAMA_MODEL", "qwen2.5:0.5b"),
        "fallback": os.getenv("OLLAMA_FALLBACK_MODEL", "llama3.2:1b"),
        "t_primary": float(os.getenv("OLLAMA_PRIMARY_TIMEOUT", "20")),
        "t_fallback": float(os.getenv("OLLAMA_TIMEOUT", "60")),
        "keep_alive": os.getenv("OLLAMA_KEEP_ALIVE", "30m"),
        "num_ctx": int(os.getenv("OLLAMA_NUM_CTX", "2048")),
        "max_tokens": int(os.getenv("LLM_MAX_TOKENS", "200")),
    }


def _clean(text: str) -> str:
    """Some reasoning models print <think>...</think>. Hide that part."""
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def _call(model: str, prompt: str, timeout: float) -> str:
    c = _cfg()
    r = requests.post(
        f"{c['url']}/api/chat",
        json={
            "model": model,
            "stream": False,
            "keep_alive": c["keep_alive"],
            "options": {"num_predict": c["max_tokens"], "num_ctx": c["num_ctx"]},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        },
        timeout=timeout,
    )
    r.raise_for_status()
    return _clean(r.json()["message"]["content"])


def ask_ai_info(prompt: str, model: str = None):
    """Returns (text, model_that_answered, list_of_failures)."""
    c = _cfg()
    if model:
        tries = [(model, c["t_fallback"])]
    else:
        tries = [(c["model"], c["t_primary"])]
        if c["fallback"] and c["fallback"] != c["model"]:
            tries.append((c["fallback"], c["t_fallback"]))

    failures = []
    for name, timeout in tries:
        try:
            return _call(name, prompt, timeout), name, failures
        except Exception as e:
            failures.append(f"{name}: {type(e).__name__}: {str(e)[:140]}")
    return "AI is unavailable right now.", None, failures


def ask_ai(prompt: str, model: str = None) -> str:
    """Use this in app.py."""
    return ask_ai_info(prompt, model)[0]


def installed_models():
    c = _cfg()
    r = requests.get(f"{c['url']}/api/tags", timeout=5)
    r.raise_for_status()
    return [m["name"] for m in r.json().get("models", [])]


# ---------- command line ----------

def _cli():
    parser = argparse.ArgumentParser(description="Ask the local Ollama AI used by THREATINTEL.")
    parser.add_argument("question", nargs="*", help="your question")
    parser.add_argument("-m", "--model", help="use only this model")
    parser.add_argument("--models", action="store_true", help="list installed models")
    parser.add_argument("--warm", action="store_true", help="load the models into memory")
    parser.add_argument("--compare", nargs="+", metavar="MODEL", help="time these models")
    args = parser.parse_args()
    question = " ".join(args.question).strip() or "In two sentences, what is a file hash used for in malware analysis?"
    c = _cfg()

    if args.models:
        try:
            have = installed_models()
        except Exception as e:
            print(f"Cannot reach Ollama at {c['url']}: {type(e).__name__}. Is it running?")
            return
        for name in have:
            tag = []
            if name == c["model"]:
                tag.append("fast model")
            if name == c["fallback"]:
                tag.append("fallback")
            print(f"  {name}  {'(' + ', '.join(tag) + ')' if tag else ''}")
        return

    if args.warm:
        for name in {c["model"], c["fallback"]}:
            t = time.perf_counter()
            try:
                _call(name, "hi", 300)
                print(f"[{name}] loaded in {time.perf_counter() - t:.1f}s")
            except Exception as e:
                print(f"[{name}] failed: {type(e).__name__}: {str(e)[:140]}")
        return

    if args.compare:
        _call_cache = {}
        for name in args.compare:
            t = time.perf_counter()
            try:
                _call(name, "hi", 300)          # first call loads the model; not timed
                load = time.perf_counter() - t
                t = time.perf_counter()
                text = _call(name, question, 300)
                took = time.perf_counter() - t
                print(f"[{name}] load {load:.1f}s, answer {took:.1f}s\n{text}\n")
            except Exception as e:
                print(f"[{name}] failed: {type(e).__name__}: {str(e)[:140]}\n")
        return

    t = time.perf_counter()
    text, used, failures = ask_ai_info(question, args.model)
    print(text)
    for f in failures:
        print(f"\n[failed] {f}")
    print(f"\n(answered by: {used}, {time.perf_counter() - t:.1f}s)")


if __name__ == "__main__":
    _cli()
