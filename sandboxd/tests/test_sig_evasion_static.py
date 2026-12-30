"""What the signatures of the submitted file itself decide: how many YARA rules named it, a second extension in its name, a date and names in its PE
header. The fields are those the static pass writes (`_target`)."""
from __future__ import annotations

import struct

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_pe_static import pe
from sandboxd.tests.test_sig_evasion_patterns import module_loader, signature_class  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import Trace, cape_analysis, matched

pytest.importorskip("pefile")


def report(tmp_path, sample, rules=0):
    config = PostprocessingConfig()
    config.yara.rules_directory = tmp_path / "rules"
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "general.yar").write_text("".join(f'rule r{n} {{ strings: $a = "MARKER" condition: $a }}\n' for n in range(max(rules, 1))))
    job = tmp_path / "job"
    job.mkdir()
    (job / "trace.log").write_text(Trace(direct=True).text())
    return matched(cape_analysis.run_cape(PostprocessContext(job, config, TargetOs.WINDOWS), CapeConfigSection(capa=False, compress_trace=False), sample))


@pytest.mark.parametrize("rules, weight", ((1, 1), (3, 1), (4, 3), (6, 3)))
def test_a_file_that_four_rules_name_weighs_more(tmp_path, module_loader, rules, weight):  # noqa: F811
    pytest.importorskip("yara_x")
    (tmp_path / "a.txt").write_bytes(b"a text with a MARKER in it\n")
    got = report(tmp_path, tmp_path / "a.txt", rules)["binary_yara"]
    assert got["weight"] == weight and ("multiple" in got["description"]) is (rules > 1)


@pytest.mark.parametrize("name, kind", (("invoice.pdf.exe", "PDF"), ("invoice.PDF.exe", "PDF"), ("invoice.pdf.EXE", "PDF"), ("Order_2026.DocX.Scr", "Word 2007+"),
                                        ("setup.exe", None), ("PDFCreator.exe", None), ("report.pdf", None), ("app.v2.EXE", None)))
def test_a_second_extension_is_one_in_any_letter_case(tmp_path, module_loader, name, kind):  # noqa: F811
    (tmp_path / name).write_bytes(b"MZ")
    got = report(tmp_path, tmp_path / name).get("mimics_extension")
    assert kind in got["description"] if kind else not got


def static(tmp_path, name, *sections, stamp=0x5F000000, **header):
    """(whether signature `name` matches, its anomalies, its severity) for a PE with this header, as the static pass describes it."""
    load_signatures(CapeConfigSection().community)
    path = pe(tmp_path / "a.exe", *(sections or (b".text",)), **header)
    data = bytearray(path.read_bytes())
    data[0x48:0x4C] = struct.pack("<L", stamp)
    path.write_bytes(data)
    signature = signature_class(name)({"target": cape_analysis._target(TargetOs.WINDOWS, path, None), "info": {}})
    return signature.run(), [d["anomaly"] for d in signature.data if "anomaly" in d], signature.severity


JUNE_1992, IN_1994, IN_1997, IN_2004, IN_2010 = 0x2A425E19, 760000000, 860000000, 1090000000, 1270000000


@pytest.mark.parametrize("osversion, stamp, early", (((4, 0), IN_1994, True), ((5, 1), IN_1997, True), ((5, 2), IN_1997, True), ((5, 1), IN_2004, False),
                                                     ((5, 0), 0, False), ((4, 0), JUNE_1992, False), ((5, 0), JUNE_1992, False),
                                                     ((6, 0), IN_1997, False), ((10, 0), IN_2010, False)))
def test_a_program_older_than_the_windows_it_needs(tmp_path, module_loader, osversion, stamp, early):  # noqa: F811
    """Not every early date is a false one: Delphi wrote June 1992 for years, and a linker of 6.0 and later can write a hash of the file, which is any date."""
    ran, anomalies, _ = static(tmp_path, "static_pe_anomaly", osversion=osversion, stamp=stamp)
    assert (anomalies == ["Timestamp on binary predates the release date of the OS version it requires by at least a year"]) is early and bool(ran) is early


@pytest.mark.parametrize("section, unprintable", ((b"\xe9\x01.x", True), (b".te\x00xt", True), (b"\xd2\xe5\xea\xf1\xf2", True),
                                                  (b"UPX0", False), (b"/4", False), (b"CODE", False), (b".gnu_dbg", False), (b"PAGE   ", False)))
def test_a_section_name_nobody_can_read(tmp_path, module_loader, section, unprintable):  # noqa: F811
    _, anomalies, _ = static(tmp_path, "static_pe_anomaly", b".text", section)
    assert ("Unprintable characters found in section name" in anomalies) is unprintable


DEVELOPMENT, FOREIGN = "development path", "non-ascii characters"


@pytest.mark.parametrize("pdb, said, severity", (
    ("D:\\Проекты\\tool.pdb".encode(), FOREIGN, 2), (b"C:\\caf\xe9\\x64\\Release\\tool.pdb", FOREIGN, 2), (b"E:\\Desktop\\a\\tool.pdb", DEVELOPMENT, 2),
    (b"D:\\src\\WindowsApplication1\\obj\\Release\\WindowsApplication1.pdb", DEVELOPMENT, 2), (b"D:\\build\\Release\\tool.pdb", None, 1),
    (b"tool.pdb", None, 1)))
def test_what_a_pdb_path_tells(tmp_path, module_loader, pdb, said, severity):  # noqa: F811
    ran, anomalies, got = static(tmp_path, "static_pe_pdbpath", pdb=pdb)
    assert ran and got == severity and ([said in a for a in anomalies] == [True] if said else anomalies == [])
