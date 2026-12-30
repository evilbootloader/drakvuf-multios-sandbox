"""The evidence of a signature is the sample's text: it has a largest size, and what is left out is counted."""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_cape_split import cape_analysis  # noqa: F401 - puts the plugin where its imports are found
from sandboxd.postprocessing.plugins.cape_plugin import evidence
from sandboxd.postprocessing.plugins.cape_plugin.abstracts import Signature


def result(data, new_data=()):
    signature = Signature(results={})
    signature.name, signature.data, signature.new_data = "s", list(data), list(new_data)
    return signature.as_result()


def test_ordinary_evidence_is_as_the_signature_left_it():
    data = [{"command": "cmd /c echo x"}, {"type": "call", "pid": 100, "cid": 7, "seqid": 3}]
    new = [{"process": {"process_name": "a.exe", "process_id": 100}, "signs": [{"type": "file", "value": "C:\\\\x"}]}]
    found = result(data, new)
    assert (found["data"], found["new_data"]) == (data, new) and "left_out" not in found


def test_a_text_said_once_for_each_keyword_is_there_once():
    assert result([{"command": "certutil -urlcache"}] * 5)["data"] == [{"command": "certutil -urlcache"}]


@pytest.mark.parametrize("text", ("A" * 1_000_000, b"\xff" * 1_000_000), ids=("text", "bytes"))
def test_a_long_text_says_how_much_of_it_is_missing(text):
    [entry] = result([{"buffer": text}])["data"]
    assert entry["buffer"].endswith("[995904 more characters]") and len(entry["buffer"]) < evidence.MAX_TEXT + 40


def test_all_of_it_together_has_a_largest_size_and_the_rest_is_counted():
    found = result(({"command": f"{n} " + "x" * 3000} for n in range(500)), [{"process": None, "signs": [{"type": "t", "value": "y" * 3000}]}])
    assert len(json.dumps([found["data"], found["new_data"]])) < evidence.MAX_BYTES + 5000
    assert len(found["data"]) + len(found["new_data"]) + found["left_out"] == 501 and found["data"][0]["command"].startswith("0 ")
