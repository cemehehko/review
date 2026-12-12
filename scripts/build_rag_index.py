#!/usr/bin/env python3
"""Собрать бинарный индекс знаний BDRAG1 из JSON-корпусов.

    scripts/build_rag_index.py -o knowledge.bin corpus_a.json [corpus_b.json ...]

Корпус — JSON-объект с массивом `cards`: у каждой карточки `title`, `keywords`
(список или строка) и `body`. Имя корпуса внутри индекса — поле `id` объекта,
иначе имя файла без расширения; по нему `lookup` фильтрует `source`.
Карточки строк лога помечаются первым ключевым словом `__<что-то>log`: в общем
поиске они открываются только словом из заголовка.

Формат (little-endian), читает `agent/src/rag.rs`:
  magic[8] = b"BDRAG1\\0\\0", version:u32 = 1
  n_sources, n_docs, n_tokens, strings_off, docs_off, inverted_off: u32
  source_table[n]: name_off, name_len
  string_pool (UTF-8)
  doc_table[n]: source_id, title_off/len, keywords_off/len, body_off/len
  inverted[n]: token_off, token_len, n_postings, postings[u32]
Индекс не должен меняться на месте, пока бот его читает: заменяйте файл целиком.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

MAGIC = b"BDRAG1\0\0"
VERSION = 1
TOKEN = re.compile(r"[0-9a-zA-Zа-яА-ЯёЁ_]+")


def tokenize(text: str) -> list[str]:
    tokens = []
    for match in TOKEN.finditer(text.lower().replace("c++", "cpp")):
        token = match.group(0)
        if len(token) < 2 and not token.isdigit():
            continue
        tokens.append(token)
    return tokens


def load(paths: list[Path]) -> tuple[list[str], list[tuple[str, str, str, str]]]:
    sources: list[str] = []
    docs: list[tuple[str, str, str, str]] = []
    for path in paths:
        corpus = json.loads(path.read_text(encoding="utf-8"))
        name = str(corpus.get("id") or path.stem)
        if name in sources:
            raise SystemExit(f"{path}: корпус {name!r} уже есть")
        sources.append(name)
        for card in corpus.get("cards", []):
            body = str(card.get("body", ""))
            if not body.strip():
                continue
            keywords = card.get("keywords", "")
            if not isinstance(keywords, str):
                keywords = " ".join(str(k) for k in keywords)
            docs.append((name, str(card.get("title", "")), keywords, body))
    return sources, docs


def build(sources: list[str], docs: list[tuple[str, str, str, str]]) -> bytes:
    pool = bytearray()
    interned: dict[str, tuple[int, int]] = {}

    def intern(text: str) -> tuple[int, int]:
        if text not in interned:
            raw = text.encode("utf-8")
            interned[text] = (len(pool), len(raw))
            pool.extend(raw)
        return interned[text]

    source_refs = [intern(name) for name in sources]
    rows = []
    inverted: dict[str, set[int]] = defaultdict(set)
    for index, (source, title, keywords, body) in enumerate(docs):
        rows.append((sources.index(source), intern(title), intern(keywords), intern(body)))
        for token in set(tokenize(f"{title} {keywords} {body}")):
            inverted[token].add(index)
    tokens = sorted(inverted)
    token_refs = [intern(token) for token in tokens]

    header = 8 + 4 * 7
    strings_off = header + len(sources) * 8
    docs_off = strings_off + len(pool)
    inverted_off = docs_off + len(docs) * 28
    out = bytearray(MAGIC)
    out += struct.pack("<7I", VERSION, len(sources), len(docs), len(tokens), strings_off, docs_off, inverted_off)
    for off, length in source_refs:
        out += struct.pack("<II", off, length)
    out += pool
    for sid, title, keywords, body in rows:
        out += struct.pack("<7I", sid, *title, *keywords, *body)
    for token, (off, length) in zip(tokens, token_refs):
        postings = sorted(inverted[token])
        out += struct.pack("<III", off, length, len(postings))
        out += struct.pack(f"<{len(postings)}I", *postings)
    return bytes(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", "--output", required=True, type=Path)
    parser.add_argument("corpora", nargs="+", type=Path)
    args = parser.parse_args()
    sources, docs = load(args.corpora)
    blob = build(sources, docs)
    tmp = args.output.with_suffix(args.output.suffix + ".tmp")
    tmp.write_bytes(blob)
    tmp.replace(args.output)  # замена файла целиком: открытый mmap читает старый
    print(f"{args.output}: {len(blob)} байт, корпусов {len(sources)}, документов {len(docs)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
