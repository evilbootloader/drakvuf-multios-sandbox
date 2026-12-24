"""The Network tab names what the report left out as the guest's own: the sample
chooses names, and one of its own among them must be seen (2026-12-24: the page
had a number)."""

from __future__ import annotations

import json

import cape_fixture as F
from test_ui_report import _job


def tab(client, conn, put_object, **nmap) -> str:
    doc = F.document()
    doc["behavior"]["network_map"].update(nmap)
    job = _job(conn, put_object, objects={"cape_results.json": json.dumps(doc).encode()})
    return client.get(f"/ui/jobs/{job}/tabs?tab=network").text


def test_what_was_left_out_is_named(client, conn, put_object):
    page = tab(client, conn, put_object, filtered={"dns": 2, "requests": 231}, filtered_unnamed={"requests": 31},
               filtered_names={"dns": ["wpad", "crl.microsoft.com"], "requests": ["http://crl.microsoft.com/a"]})
    assert "dns 2" in page and "requests 231" in page
    assert ">wpad<" in page and ">crl.microsoft.com<" in page and ">http://crl.microsoft.com/a<" in page and "and 31 more" in page


def test_the_names_are_text_of_the_samples(client, conn, put_object):
    names = ["http://localhost/<img src=x onerror=alert(1)>", "a" * 5000, 7, None] + [f"http://localhost/{n}" for n in range(500)]
    page = tab(client, conn, put_object, filtered={"requests": 504}, filtered_names={"requests": names})
    assert "&lt;img src=x onerror=alert(1)&gt;" in page and "<img src=x" not in page
    assert "a" * 301 not in page and "http://localhost/100<" in page and "http://localhost/300<" not in page


def test_a_report_from_before_has_the_numbers(client, conn, put_object):
    page = tab(client, conn, put_object, filtered={"dns": 2})
    assert "Left out as the guest's own or as noise: dns 2." in page
    assert "Left out" not in tab(client, conn, put_object, filtered={})
