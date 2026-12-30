"""A chunk of the call log ends early where its calls are long: the page reads none of more than 32 MiB of text."""
from __future__ import annotations

import gzip
import json

from sandboxd.tests.test_cape_split import cape_analysis


def test_long_calls_end_a_chunk_early_and_every_call_is_where_the_index_says(tmp_path, monkeypatch):
    monkeypatch.setattr(cape_analysis, "MAX_CHUNK_BYTES", 20_000)
    monkeypatch.setattr(cape_analysis, "_call_row", lambda call: call)
    calls = [{"cid": n, "category": "file", "api": "NtWriteFile", "tid": 1, "text": "x" * (9_000 if 50 <= n < 60 else 10)} for n in range(450)]
    log = cape_analysis._CallsLog(tmp_path)
    assert log.add({"seqid": 1, "process_id": 130}, iter(calls)) == 450
    log.close()
    chunks = json.loads((tmp_path / cape_analysis.CALLS_INDEX).read_bytes())["processes"]["1"]["chunks"]
    raw, found, largest = (tmp_path / cape_analysis.CALLS_LOG).read_bytes(), [], 0
    for offset, length, first, categories in chunks:
        text = gzip.decompress(raw[offset:offset + length])
        rows = [json.loads(line) for line in text.splitlines()]
        assert first == len(found) and sum(categories.values()) == len(rows) <= cape_analysis.CALLS_PER_CHUNK
        found += [r["cid"] for r in rows]
        largest = max(largest, len(text))
    assert found == list(range(450)) and largest < 20_000 + 9_100
    assert len(chunks) > 3      # three, by the number of calls alone
