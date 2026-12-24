#!/usr/bin/env python3
"""Enforce the token limit for the complete skill, including front matter and examples."""
import os
from pathlib import Path

from compare_langs import ROOT, tokenize_batch

LIMIT = 3400

if __name__ == "__main__":
    directory = Path(__file__).resolve().parent
    tokenizer = directory / "node_modules/js-tiktoken"
    if tokenizer.is_dir():
        os.environ["QQ_TIKTOKEN_PATH"] = str(tokenizer)
    skill = (ROOT / "skills/qq/SKILL.md").read_bytes().decode("utf-8")
    counts = tokenize_batch({"skill": skill})
    if counts is None:
        raise SystemExit("Install Node and run npm ci --prefix bench/agent_cost --ignore-scripts")
    tokens = counts["skill"]["o200k"]
    print(f"skills/qq/SKILL.md uses {tokens}/{LIMIT} o200k_base tokens")
    if tokens > LIMIT:
        raise SystemExit(f"Shorten the skill by at least {tokens - LIMIT} tokens")
