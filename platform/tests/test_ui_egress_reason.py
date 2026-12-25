"""The job page says why a run did not get the network it asked for (NV03).

The host sends the reason with what it applied, and until 2026-12-25 only the API showed it: the page had
`applied: offline` and nothing on whether the sample, the exit or the host was the cause.
"""
from __future__ import annotations

import pytest
from conftest import owner_id
from psycopg.types.json import Jsonb

REASON = ("an earlier job's addresses may still be in the tor of VLAN 2, which could not be restarted <b>at launch</b>; "
          "ran with no network instead")


def _page(client, conn, applied: dict) -> str:
    job_id = conn.execute(
        """
        INSERT INTO jobs (target_os, submitted_filename, state, sha256, size_bytes, detected_type, owner,
                          egress_mode, egress_exit, egress_applied)
        VALUES ('ubuntu', 'a.bin', 'completed', 'af9c4ea0', 19, 'ELF', %s, 'tor', 'tor-default', %s)
        RETURNING id
        """, (owner_id(conn), Jsonb(applied))).fetchone()[0]
    return client.get(f"/ui/jobs/{job_id}").text


def test_a_downgraded_run_says_why(client, conn):
    page = _page(client, conn, {"mode": "offline", "exit": "offline", "caveats": [], "reason": REASON})
    assert "applied: offline" in page
    assert "in the tor of VLAN 2, which could not be restarted" in page
    assert "<b>at launch</b>" not in page, "the host's text is escaped like any other"


@pytest.mark.parametrize("applied", [{"mode": "tor", "exit": "tor-default", "caveats": ["tcp-only"]},
                                     {"mode": "offline", "exit": "offline", "caveats": []}])
def test_a_run_without_a_reason_shows_none(client, conn, applied):
    """What it asked for, or a host from before the reason was sent. Control: true before this change as well."""
    page = _page(client, conn, applied)
    assert ("applied: offline" in page) is (applied["mode"] == "offline")
    assert "None" not in page.split("<dt>Network</dt>")[1].split("</dd>")[0]
