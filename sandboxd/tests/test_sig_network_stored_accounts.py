"""The accounts that mail, FTP and messenger programs and wallets store are known by the paths they really have."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import HKCU, fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

LOCAL, ROAMING = "C:\\Users\\u\\AppData\\Local", "C:\\Users\\u\\AppData\\Roaming"
SOFTWARE = HKCU + "\\Software"
FILES = {
    "infostealer_mail": [LOCAL + "\\Microsoft\\Windows Live Mail\\account{1}.oeaccount", ROAMING + "\\Microsoft\\Address Book\\u.wab",
                         LOCAL + "\\Identities\\{1}\\Microsoft\\Outlook Express\\Inbox.dbx",
                         ROAMING + "\\Thunderbird\\Profiles\\ab12cd34.default-release\\logins.json"],
    "infostealer_im": ["C:\\Documents and Settings\\u\\Application Data\\Miranda\\u.ini", "C:\\Users\\u\\Documents\\Tencent Files\\1\\QQ\\Registry.db"],
    "infostealer_bitcoin": [ROAMING + "\\GoldCoin (GLD)\\peers.db"],
}
KEYS = {
    "infostealer_mail": [SOFTWARE + "\\Microsoft\\Windows NT\\CurrentVersion\\Windows Messaging Subsystem\\Profiles\\Outlook",
                         SOFTWARE + "\\Microsoft\\Windows Messaging Subsystem\\Profiles",
                         SOFTWARE + "\\Microsoft\\Office\\Outlook\\OMI Account Manager\\Accounts",
                         SOFTWARE + "\\Microsoft\\Internet Account Manager\\Accounts", SOFTWARE + "\\IncrediMail\\Identities",
                         SOFTWARE + "\\Microsoft\\Windows Live Mail"],
    "infostealer_ftp": [SOFTWARE + "\\FTP Explorer\\FTP Explorer\\Workspace", SOFTWARE + "\\NCH Software\\CoreFTP\\Sites"],
    "infostealer_im": [SOFTWARE + "\\America Online\\AIM6\\Passwords", SOFTWARE + "\\Beyluxe Messenger\\u", SOFTWARE + "\\Google\\Google Talk\\Accounts"],
}


def test_every_store_is_known_by_its_path(tmp_path):
    """One run that looks for all of them; each has to be in the evidence."""
    trace = Sample()
    for name in sum(FILES.values(), []):
        trace.file(name)
    for name in sum(KEYS.values(), []):
        trace.key(name)
    found = trace.matched(tmp_path)
    for signature in {*FILES, *KEYS}:
        seen = {str(d.get("file") or d.get("regkey")).lower() for d in found[signature]["data"]}
        wanted = {f.lower() for f in FILES.get(signature, [])} | {k.replace(HKCU, "HKEY_CURRENT_USER").lower() for k in KEYS.get(signature, [])}
        assert wanted <= seen, (signature, wanted - seen)


def test_a_program_that_can_send_a_mail_is_no_thief(tmp_path):
    """mapi32.dll asks which library to load."""
    trace = Sample().key("\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows Messaging Subsystem\\MSMapiApps") \
        .query("\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows Messaging Subsystem", "MAPI").file(LOCAL + "\\Microsoft\\Windows Mail App\\x.dat")
    assert not {*FILES, *KEYS} & set(trace.matched(tmp_path))
