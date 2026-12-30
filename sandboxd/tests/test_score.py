"""The score and its word for an executable: every signature that matched counts for something, and none makes an ordinary program Malicious that
did not before."""
from __future__ import annotations

import itertools

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.scoring import calc_scoring


def scored(*sigs):
    """(score, word) of an executable that ran, with these signatures: (severity, weight, confidence, categories)."""
    results = {"target": {"category": "file", "file": {"type": "ELF 64-bit LSB executable, x86-64"}}, "behavior": {"processtree": [{"pid": 1}]}}
    return calc_scoring(results, [{"name": f"s{n}", "severity": s, "weight": w, "confidence": c, "categories": list(k)}
                                  for n, (s, w, c, k) in enumerate(sigs)])


ESCAPE = (3, 1, 70, ("privilege_escalation", "exploit"))        # linux_container_escape
PWNKIT = (3, 1, 90, ("exploit", "privilege_escalation"))
SECRETS = (3, 1, 100, ("credential_dumping",))                  # registry_lsa_secrets_access
MINERS = (3, 1, 90, ("cryptomining",))


@pytest.mark.parametrize("sig", [ESCAPE, PWNKIT, SECRETS, MINERS, (2, 1, 100, ("evasion",)), (1, 1, 100, ("dropper",)),
                                 (3, 1, 70, ("wiper",))])       # linux_mass_deletion: malicious, and not sure enough
def test_a_signature_of_any_category_is_worth_something(sig):
    score, word = scored(sig)
    assert score > 0 and word == "Clean"        # what one of a listed category is worth: under 4
    listed = scored((*sig[:3], ("injection",)))
    assert (score, word) == listed


def test_several_of_them_are_suspicious_and_never_malicious():
    assert scored(ESCAPE, PWNKIT, SECRETS)[1] == "Suspicious"
    assert scored(*[(5, 5, 100, ("exploit",))] * 9) == (6.0, "Suspicious")


def test_a_small_listed_one_beside_them_does_not_hide_them():
    alone = scored(ESCAPE, PWNKIT, SECRETS)
    assert scored(ESCAPE, PWNKIT, SECRETS, (1, 1, 80, ("generic",))) == alone


def test_an_ordinary_windows_program_is_as_clean_as_it_was():
    """The nine signatures of the recorded run w-d-b2 (2026-12-29): a program that reads the locale, the memory size and a tick count."""
    ordinary = [(1, 1, 100, ("antivm",)), (1, 1, 100, ("location_discovery",)), (1, 1, 100, ("location_discovery", "geofence")),
                (1, 1, 100, ("generic",)), (1, 1, 100, ("anti-debug",)), (1, 1, 40, ("anti-debug",)),
                (1, 1, 100, ("location_discovery", "geofence")), (2, 1, 50, ("discovery", "c2")), (3, 1, 100, ("anti-debug",))]
    score, word = scored(*ordinary)
    assert (round(score, 2), word) == (3.7, "Clean")


def test_control_the_other_words_are_what_they_were():
    assert scored() == (0, "Undetected")
    assert scored((3, 1, 100, ("rootkit",)), ESCAPE)[1] == "Malicious"
    assert scored((3, 2, 100, ("injection",))) == (4.0, "Suspicious")
    # No order of the matches makes another score
    assert len({scored(*order) for order in itertools.permutations([ESCAPE, (2, 1, 100, ("evasion",)), (1, 1, 80, ("generic",))])}) == 1
