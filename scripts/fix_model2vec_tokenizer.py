#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""
Make a Model2Vec model's tokenizer agree with its embedding table.

Older versions of nomic2vec.py inserted a "[UNK]" token at vocabulary
position 1 after distillation, for model2vec-rs 0.1, which looked the unknown
token up by the name "[UNK]".  The insert moved every later token one id up
while the embedding rows stayed where they were, so each token read its
neighbour's row, and the vocabulary ended up one entry longer than the table.
model2vec-rs 0.5 reads a Unigram model's unk_id instead and refuses such a
model ("embeddings has N rows, but the tokenizer has N+1 tokens").

This script removes the inserted "[UNK]" so that token ids index their own
rows again, and points unk_id at "<unk>".  It edits tokenizer.json and
tokenizer_config.json in place, keeping the originals as *.orig, and does
nothing to a model that is already consistent.  Vectors made with the old
tokenizer used the shifted rows, so rebuild them afterwards.

Usage:
  scripts/fix_model2vec_tokenizer.py [MODEL_DIR]

MODEL_DIR defaults to ~/.cache/semcode/models/model2vec.  Needs only the
Python standard library.
"""

import json
import shutil
import struct
import sys
from pathlib import Path

INSERTED_UNK = "[UNK]"
UNK = "<unk>"


def embedding_rows(model_dir: Path) -> tuple[int, bool]:
    """Return the embedding row count and whether a token mapping exists."""
    with open(model_dir / "model.safetensors", "rb") as f:
        (header_len,) = struct.unpack("<Q", f.read(8))
        header = json.loads(f.read(header_len))
    return header["embeddings"]["shape"][0], "mapping" in header


def id_bound(tokenizer: dict) -> int:
    """One past the highest token id, as model2vec-rs computes it."""
    ids = [len(tokenizer["model"]["vocab"]) - 1]
    ids += [t["id"] for t in tokenizer.get("added_tokens", [])]
    return max(ids) + 1


def backup(path: Path) -> None:
    orig = path.with_name(path.name + ".orig")
    if not orig.exists():
        shutil.copy2(path, orig)


def fix(model_dir: Path) -> bool:
    """Fix the tokenizer files in model_dir.  Return True if anything changed."""
    tok_path = model_dir / "tokenizer.json"
    tokenizer = json.loads(tok_path.read_text(encoding="utf-8"))
    model = tokenizer["model"]
    if model.get("type") != "Unigram":
        print(f"{tok_path}: {model.get('type')} tokenizer, nothing to do")
        return False

    vocab = model["vocab"]
    rows, has_mapping = embedding_rows(model_dir)
    tokens = [entry[0] for entry in vocab]
    changed = False

    if (
        not has_mapping
        and len(vocab) == rows + 1
        and len(tokens) > 1
        and tokens[1] == INSERTED_UNK
        and UNK in tokens[2:]
    ):
        del vocab[1]
        tokens = [entry[0] for entry in vocab]
        print(f"Removed the inserted {INSERTED_UNK} token at id 1")
        changed = True

    if UNK in tokens and model.get("unk_id") != tokens.index(UNK):
        model["unk_id"] = tokens.index(UNK)
        print(f"Set unk_id to {model['unk_id']} ({UNK})")
        changed = True

    bound = id_bound(tokenizer)
    if not has_mapping and bound > rows:
        sys.exit(
            f"{tok_path}: the tokenizer has {bound} token ids but the embedding table "
            f"has {rows} rows, and this script does not know how they line up"
        )

    if changed:
        backup(tok_path)
        tok_path.write_text(json.dumps(tokenizer, separators=(",", ":")), encoding="utf-8")

    cfg_path = model_dir / "tokenizer_config.json"
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        unk = cfg.get("unk_token")
        if isinstance(unk, dict) and unk.get("content") == INSERTED_UNK:
            backup(cfg_path)
            unk["content"] = UNK
            cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            print(f"Set unk_token to {UNK} in {cfg_path.name}")
            changed = True

    if not changed:
        print(f"{model_dir}: tokenizer already matches the {rows} embedding rows")
    return changed


def main() -> None:
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print(__doc__)
        sys.exit(0 if len(sys.argv) == 2 else 2)
    default = Path.home() / ".cache" / "semcode" / "models" / "model2vec"
    model_dir = Path(sys.argv[1]).expanduser() if len(sys.argv) == 2 else default
    if fix(model_dir):
        print("Done.  Rebuild existing vectors: they were made with the shifted ids.")


if __name__ == "__main__":
    main()
