# encoding: utf-8
# Copyright (C) 2010-2015 Cuckoo Foundation, Optiv, Inc. (brad.spengler@optiv.com).
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from __future__ import annotations

import logging
import os
import socket
import threading
import timeit
from builtins import NotImplementedError
from contextlib import suppress
from typing import Dict, List

"""
try:
    import dns.resolver
except ImportError:
    logging.error("Missed dependency -> poetry install")
"""

# Only the threatfox lookup uses this, and it does not run here.
try:
    import requests
except ImportError:
    requests = None

log = logging.getLogger(__name__)

from . import cape_compat  # noqa: E402
from .api_kernel import other_control_sets  # noqa: E402
from .cape_compat import path_exists  # noqa: E402
from .evidence import bounded  # noqa: E402

# CAPE reads these from its config and optional libraries; none is here.
machinery_conf = None
HAVE_TLDEXTRACT = False
dnsbl_servers = []


class _Disabled:
    """A config section in which everything is off (`conf.abusech.threatfox`)."""

    def __getattr__(self, name):
        return _Disabled()

    def __bool__(self):
        return False


integrations_conf = _Disabled()


def url_validator(url, *args, **kwargs):
    return bool(url) and "://" in str(url)

"""
from data.dnsbl import dnsbl_servers
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import cape_compat.CUCKOO_ROOT
from lib.cuckoo.common.dictionary import Dictionary
from lib.cuckoo.common.exceptions import (
    CuckooCriticalError,
    CuckooDependencyError,
    CuckooMachineError,
    CuckooOperationalError,
    CuckooReportError,
)
from lib.cuckoo.common.integrations.mitre import mitre_load
from lib.cuckoo.common.path_utils import path_exists, path_mkdir
from lib.cuckoo.common.url_validate import url as url_validator
from lib.cuckoo.common.utils import create_folder, get_memdump_path, load_categories
from lib.cuckoo.core.database import Database, _Database
from lib.cuckoo.core.data.task import Task
from lib.cuckoo.core.data.machines import Machine
"""

try:
    import re2 as re
except ImportError:
    import re

"""
try:
    import libvirt

    HAVE_LIBVIRT = True
except ImportError:
    HAVE_LIBVIRT = False

try:
    from tldextract import TLDExtract

    HAVE_TLDEXTRACT = True
    logging.getLogger("filelock").setLevel("WARNING")
except ImportError:
    HAVE_TLDEXTRACT = False
repconf = Config("reporting")
integrations_conf = Config("integrations")
_, categories_need_VM = load_categories()

mitre, HAVE_MITRE, _ = mitre_load(repconf.mitre.enabled)

log = logging.getLogger(__name__)
cfg = Config()
machinery_conf = Config(cfg.cuckoo.machinery)

myresolver = dns.resolver.Resolver()
myresolver.timeout = 5.0
myresolver.lifetime = 5.0
myresolver.domain = dns.name.Name("google-public-dns-a.google.com")
myresolver.nameserver = ["8.8.8.8"]
"""


class Processing:
    """Base abstract class for processing module."""

    order = 1
    enabled = True

    def __init__(self, results=None):
        self.analysis_path = ""
        self.task = None
        self.options = None
        self.platform = ""
        self.results = results

    def set_options(self, options):
        """Set report options.
        @param options: report options dict.
        """
        self.options = options

    def set_task(self, task):
        """Add task information.
        @param task: task dictionary.
        """
        self.task = task

    def set_platform(self, platform):
        """Add platform information.
        @param platform: target OS.
        """
        self.platform = platform


    def set_path(self, analysis_path):
        """Set paths.
        @param analysis_path: analysis folder path.
        """
        self.analysis_path = analysis_path
        self.aux_path = os.path.join(self.analysis_path, "aux")
        self.log_path = os.path.join(self.analysis_path, "trace.log")
        self.package_files = os.path.join(self.analysis_path, "package_files")
        self.file_path = os.path.realpath(os.path.join(self.analysis_path, "binary"))
        self.dropped_path = os.path.join(self.analysis_path, "extracted")
        self.files_metadata = os.path.join(self.analysis_path, "files.json")
        self.procdump_path = os.path.join(self.analysis_path, "procdumps")
        self.CAPE_path = os.path.join(self.analysis_path, "CAPE")
        self.logs_path = os.path.join(self.analysis_path, "logs")
        self.shots_path = os.path.join(self.analysis_path, "screenshots")
        self.pcap_path = os.path.join(self.analysis_path, "capture.pcap")
        self.pmemory_path = os.path.join(self.analysis_path, "dumps")
        self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        # self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        self.network_path = os.path.join(self.analysis_path, "network")
        self.tlsmaster_path = os.path.join(self.analysis_path, "tlsmaster.txt")
        self.self_extracted = os.path.join(self.analysis_path, "selfextracted")
        self.reports_path = os.path.join(self.analysis_path, "reports")

    def add_statistic_tmp(self, name, field, pretime):
        timediff = timeit.default_timer() - pretime
        value = round(timediff, 3)

        if "temp_processing_stats" not in self.results:
            self.results["temp_processing_stats"] = {}

        if name not in self.results["temp_processing_stats"]:
            self.results["temp_processing_stats"][name] = {}

        # To be able to add yara/capa and others time summary over all processing modules
        if field in self.results["temp_processing_stats"][name]:
            self.results["temp_processing_stats"][name][field] += value
        else:
            self.results["temp_processing_stats"][name][field] = value

    def run(self):
        """Start processing.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError


class Signature:
    """Base class for Cuckoo signatures."""

    name = ""
    description = ""
    severity = 1
    confidence = 100
    weight = 1
    categories = []
    families = []
    authors = []
    references = []
    alert = False
    enabled = True
    minimum = None
    maximum = None
    ttps = []
    mbcs = []

    # Higher order will be processed later (only for non-evented signatures)
    # this can be used for having meta-signatures that check on other lower-
    # order signatures being matched
    order = 0

    evented = False
    # DRAKVUF: an evented signature that reads the kernel's side of calls --
    # the syscall, procmon, filetracer, unixsocketmon, ptracemon and ebpfmon
    # records, keyed `syscall` rather than `api` -- instead of apimon/libmon
    # calls. Its filter_apinames name syscalls (prctl, connect,
    # do_execveat_common...). One side only, so a signature never counts an
    # Nt* API and the Nt* service it issues as two calls.
    kernel_calls = False
    filter_processnames = set()
    filter_apinames = set()
    filter_categories = set()
    filter_analysistypes = set()
    banned_suricata_sids = ()

    def __init__(self, results=None):
        self.data = []
        self.new_data = []
        self.results = results
        # Per instance: a signature that adds to these as it runs
        # (`self.ttps += [...]`, all/family_proxyback.py) otherwise extends
        # the class's list in place -- Signature's own when its class
        # declares none, so every signature declaring none got its TTPs.
        self.ttps = list(self.ttps)
        self.mbcs = list(self.mbcs)
        self.families = list(self.families)
        self._current_call_cache = None
        self._current_call_dict = None
        self._current_call_raw_cache = None
        self._current_call_raw_dict = None
        self.hostname2ips = {}
        self.machinery_conf = machinery_conf
        self.matched = False

        # These are set during the iteration of evented signatures
        self.pid = None
        self.seqid = None
        self.cid = None
        self.call = None

    def statistics_custom(self, pretime, extracted: bool = False):
        """
        Aux function for custom stadistics on signatures
        @param pretime: start time as datetime object
        @param extracted: conf extraction from inside signature to count success extraction vs sig run
        """
        timediff = timeit.default_timer() - pretime
        self.results["custom_statistics"] = {
            "name": self.name,
            "time": round(timediff, 3),
            "extracted": int(extracted),
        }

    def set_path(self, analysis_path):
        """Set analysis folder path.
        @param analysis_path: analysis folder path.
        """
        self.analysis_path = analysis_path
        self.conf_path = os.path.join(self.analysis_path, "analysis.conf")
        self.file_path = os.path.realpath(os.path.join(self.analysis_path, "binary"))
        self.dropped_path = os.path.join(self.analysis_path, "extracted")
        self.procdump_path = os.path.join(self.analysis_path, "procdumps")
        self.CAPE_path = os.path.join(self.analysis_path, "CAPE")
        self.reports_path = os.path.join(self.analysis_path, "reports")
        self.shots_path = os.path.join(self.analysis_path, "shots")
        self.pcap_path = os.path.join(self.analysis_path, "dump.pcap")
        self.pmemory_path = os.path.join(self.analysis_path, "memory")
        # self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        self.memory_path = os.path.join(self.analysis_path, "memory.dmp")
        self.self_extracted = os.path.join(self.analysis_path, "selfextracted")
        self.files_metadata = os.path.join(self.analysis_path, "files.json")

    def yara_detected(self, name):
        name_pattern = re.compile(name, re.I)

        def _check_matches(data_block, path, label_override=None):
            if not isinstance(data_block, dict):
                return

            for keyword in ("cape_yara", "yara"):
                for yara_block in data_block.get(keyword, []):
                    if name_pattern.search(yara_block.get("name", "")):
                        label = label_override if label_override else keyword
                        yield label, path, yara_block, data_block

        def _process_selfextract(parent_block):
            selfextract = parent_block.get("selfextract")
            if not selfextract:
                return

            tools_iter = selfextract.values() if isinstance(selfextract, dict) else []

            for toolsblock in tools_iter:
                for extracted_file in toolsblock.get("extracted_files", []) or []:
                    yield from _check_matches(
                        extracted_file,
                        path=extracted_file.get("path"),
                        label_override="sample"
                    )

        results = self.results
        target = results.get("target", {})

        # 1. Procesar Target
        if target.get("category") in ("file", "static") and target.get("file"):
            file_info = target["file"]
            yield from _check_matches(file_info, file_info.get("path"), label_override="sample")
            yield from _process_selfextract(file_info)

        cape_payloads = results.get("CAPE", {}).get("payloads", []) or []
        for block in cape_payloads:
            yield from _check_matches(block, block.get("path"))
            yield from _process_selfextract(block)

        search_keys = ("procdump", "procmemory", "extracted", "dropped")
        for keyword in search_keys:
            blocks = results.get(keyword, []) or []
            if not blocks:
                continue

            for block in blocks:
                if not isinstance(block, dict):
                    continue

                path = block.get("path", "")
                yield from _check_matches(block, path, label_override=keyword)

                if keyword == "procmemory":
                    for pe in block.get("extracted_pe", []) or []:
                        yield from _check_matches(pe, pe.get("path"), label_override="extracted_pe")

                yield from _process_selfextract(block)

        # ToDo not sure if static still exist
        office_info = results.get("static", {}).get("office", {})
        macro_info = office_info.get("Macro", {}).get("info", [])
        analysis_id = str(results.get("info", {}).get("id", "unknown"))
        macro_base_path = os.path.join(cape_compat.CUCKOO_ROOT, "storage", "analyses", analysis_id, "macros")

        if macro_info:
            if isinstance(macro_info, list):
                for item in macro_info:
                    yield from _check_matches(item, os.path.join(macro_base_path, item.get("name", "macro")), label_override="macro")
            elif isinstance(macro_info, dict):
                for macroname, macro_data in macro_info.items():
                    yield from _check_matches(macro_data, os.path.join(macro_base_path, macroname), label_override="macro")

        xlm_info = office_info.get("XLMMacroDeobfuscator", {}).get("info", {})
        if xlm_info:
            for yara_block in xlm_info.get("yara_macro", []) or []:
                if name_pattern.search(yara_block.get("name", "")):
                    yield (
                        "macro",
                        os.path.join(macro_base_path, "xlm_macro"),
                        yara_block,
                        xlm_info
                    )

    def signature_matched(self, signame: str) -> bool:
        # Check if signature has matched (useful for ordered signatures)
        matched_signatures = [sig["name"] for sig in self.results.get("signatures", [])]
        return signame in matched_signatures

    def get_signature_data(self, signame: str) -> List[Dict[str, str]]:
        # Retrieve data from matched signature (useful for ordered signatures)
        if self.signature_matched(signame):
            signature = next((match for match in self.results.get("signatures", []) if match.get("name") == signame), None)

            if signature:
                return signature.get("data", []) + signature.get("new_data", [])
        return []

    def add_statistic(self, name, field, value):
        if name not in self.results["statistics"]["signatures"]:
            self.results["statistics"]["signatures"][name] = {}

        self.results["statistics"]["signatures"][name][field] = value

    def get_pids(self):
        pids = []
        logs = os.path.join(cape_compat.CUCKOO_ROOT, "storage", "analyses", str(self.results["info"]["id"]), "logs")
        processes = self.results.get("behavior", {}).get("processtree", [])
        if processes:
            for pid in processes:
                pids.append(int(pid.get("pid", "")))
                pids += [int(cpid["pid"]) for cpid in pid.get("children", []) if "pid" in cpid]
        # in case if bsons too big
        if path_exists(logs):
            pids += [int(pidb.replace(".bson", "")) for pidb in os.listdir(logs) if ".bson" in pidb]

        #  in case if injection not follows
        if self.results.get("procmemory") is not None:
            pids += [int(block["pid"]) for block in self.results["procmemory"]]
        if self.results.get("procdump") is not None:
            pids += [int(block["pid"]) for block in self.results["procdump"]]

        log.debug(list(set(pids)))
        return list(set(pids))

    def advanced_url_parse(self, url):
        if HAVE_TLDEXTRACT:
            EXTRA_SUFFIXES = ("bit",)
            parsed = False
            try:
                parsed = TLDExtract(extra_suffixes=EXTRA_SUFFIXES, suffix_list_urls=None)(url)
            except Exception as e:
                log.error(e)
            return parsed
        else:
            log.info("missed tldextract dependency")

    def _get_ip_by_host(self, hostname):
        return next(
            (
                [data.get("ip", "")]
                for data in self.results.get("network", {}).get("hosts", [])
                if data.get("hostname", "") == hostname
            ),
            [],
        )

    def _get_ip_by_host_dns(self, hostname):
        ips = []

        try:
            answers = myresolver.query(hostname, "A")
            for rdata in answers:
                n = dns.reversename.from_address(rdata.address)
                try:
                    answers_inv = myresolver.query(n, "PTR")
                    ips.extend(rdata.address for _ in answers_inv)
                except dns.resolver.NoAnswer:
                    ips.append(rdata.address)
                except dns.resolver.NXDOMAIN:
                    ips.append(rdata.address)
        except dns.name.NeedAbsoluteNameOrOrigin:
            log.warning(
                "An attempt was made to convert a non-absolute name to wire when there was also a non-absolute (or missing) origin"
            )
        except dns.resolver.NoAnswer:
            log.warning("IPs: Impossible to get response")
        except Exception as e:
            log.info(str(e))

        return ips

    def _is_ip(self, ip):
        # is this string an ip?
        try:
            socket.inet_aton(ip)
            return True
        except Exception:
            return False

    def _check_valid_url(self, url, all_checks=False):
        """Checks if url is correct
        @param url: string
        @return: url or None
        """

        try:
            if url_validator(url):
                return url
        except Exception as e:
            log.error(e)

        if all_checks:
            last = url.rfind("://")
            if url[:last] in ("http", "https"):
                url = url[last + 3 :]

        try:
            if url_validator(f"http://{url}"):
                return f"http://{url}"
        except Exception as e:
            log.error(e)

    def _check_value(self, pattern, subject, regex=False, all=False, ignorecase=True):
        """Checks a pattern against a given subject.
        @param pattern: string or expression to check for.
        @param subject: target of the check.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: in non-regex instances, should we ignore case for matches?
                            defaults to true
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        if regex:
            if all:
                retset = set()
            # DOTALL, which CAPE does not have: a command, a file name and a
            # key are the sample's to choose, and a line break before what
            # `.*x.*` looks for ended the search there
            exp = re.compile(pattern, re.IGNORECASE | re.DOTALL)
            if isinstance(subject, list):
                for item in subject:
                    if exp.match(item):
                        if all:
                            retset.add(item)
                        else:
                            return item
            elif exp.match(subject):
                if all:
                    retset.add(subject)
                else:
                    return subject
            if all and len(retset) > 0:
                return retset
        elif ignorecase:
            lowerpattern = pattern.lower()
            if isinstance(subject, list):
                for item in subject:
                    if item.lower() == lowerpattern:
                        return item
            elif subject.lower() == lowerpattern:
                return subject
        elif isinstance(subject, list):
            for item in subject:
                if item == pattern:
                    return item
        elif subject == pattern:
            return subject

        return None

    def check_process_name(self, pattern, all=False):
        if "behavior" in self.results and "processes" in self.results["behavior"]:
            for process in self.results["behavior"]["processes"]:
                if re.findall(pattern, process["process_name"], re.I):
                    return process if all else True
        return False

    def check_file(self, pattern, regex=False, all=False):
        """Checks for a file being opened.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_read_file(self, pattern, regex=False, all=False):
        """Checks for a file being read from.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("read_files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_write_file(self, pattern, regex=False, all=False):
        """Checks for a file being written to.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("write_files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_delete_file(self, pattern, regex=False, all=False):
        """Checks for a file being deleted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("delete_files", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def _check_keys(self, which, pattern, regex, all):
        """_check_value over a list of keys. The kernel lists a key of the
        control set in use as CONTROLSET001 whatever the program called it,
        and some signatures name only CurrentControlSet, some only
        ControlSet001: a pattern that names one is tried on either. What is
        returned is the key as the report lists it."""
        keys = self.results.get("behavior", {}).get("summary", {}).get(which, [])
        found = self._check_value(pattern=pattern, subject=keys, regex=regex, all=all)
        if "controlset" not in pattern.lower() or (found and not all):
            return found
        listed = {other: key for key in keys for other in other_control_sets(key)}
        others = self._check_value(pattern=pattern, subject=list(listed), regex=regex, all=all)
        if not others:
            return found
        return (found or set()) | {listed[key] for key in others} if isinstance(others, set) else listed[others]

    def check_key(self, pattern, regex=False, all=False):
        """Checks for a registry key being opened.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        return self._check_keys("keys", pattern, regex, all)

    def check_read_key(self, pattern, regex=False, all=False):
        """Checks for a registry key/value being read
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        return self._check_keys("read_keys", pattern, regex, all)

    def check_write_key(self, pattern, regex=False, all=False):
        """Checks for a registry key/value being modified
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        return self._check_keys("write_keys", pattern, regex, all)

    def check_delete_key(self, pattern, regex=False, all=False):
        """Checks for a registry key/value being modified or deleted
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        return self._check_keys("delete_keys", pattern, regex, all)

    def check_mutex(self, pattern, regex=False, all=False):
        """Checks for a mutex being opened.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("mutexes", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all, ignorecase=False)

    def check_started_service(self, pattern, regex=False, all=False):
        """Checks for a service being started.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("started_services", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_created_service(self, pattern, regex=False, all=False):
        """Checks for a service being created.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("created_services", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all)

    def check_executed_command(self, pattern, regex=False, all=False, ignorecase=True):
        """Checks for a command being executed.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: whether the search should be performed case-insensitive
                      or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        subject = self.results.get("behavior", {}).get("summary", {}).get("executed_commands", [])
        return self._check_value(pattern=pattern, subject=subject, regex=regex, all=all, ignorecase=ignorecase)

    def check_api(self, pattern, process=None, regex=False, all=False):
        """Checks for an API being called.
        @param pattern: string or expression to check for.
        @param process: optional filter for a specific process name.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        # Loop through processes.
        if all:
            retset = set()
        for item in self.results["behavior"]["processes"]:
            # Check if there's a process name filter.
            if process and item["process_name"] != process:
                continue

            # Loop through API calls. The kernel-side calls DRAKVUF adds have
            # no `api`.
            for call in item["calls"]:
                if "api" not in call:
                    continue
                # Check if the name matches.
                ret = self._check_value(pattern=pattern, subject=call["api"], regex=regex, all=all, ignorecase=False)
                if ret:
                    if all:
                        retset.update(ret)
                    else:
                        return call["api"]

        return retset if all and len(retset) > 0 else None

    def check_argument_call(self, call, pattern, name=None, api=None, category=None, regex=False, all=False, ignorecase=False):
        """Checks for a specific argument of an invoked API.
        @param call: API call information.
        @param pattern: string or expression to check for.
        @param name: optional filter for the argument name.
        @param api: optional filter for the API function name.
        @param category: optional filter for a category name.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: boolean representing whether the search is
                    case-insensitive or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        if all:
            retset = set()

        # Check if there's an API name filter (a kernel-side call has no api).
        if api and call.get("api") != api:
            return False

        # Check if there's a category filter.
        if category and call["category"] != category:
            return False

        # Loop through arguments.
        for argument in call["arguments"]:
            # Check if there's an argument name filter.
            if name and argument["name"] != name:
                continue

            # Check if the argument value matches.
            ret = self._check_value(pattern=pattern, subject=argument["value"], regex=regex, all=all, ignorecase=ignorecase)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return argument["value"]

        if all and len(retset) > 0:
            return retset

        return False

    def check_argument(self, pattern, name=None, api=None, category=None, process=None, regex=False, all=False, ignorecase=False):
        """Checks for a specific argument of an invoked API.
        @param pattern: string or expression to check for.
        @param name: optional filter for the argument name.
        @param api: optional filter for the API function name.
        @param category: optional filter for a category name.
        @param process: optional filter for a specific process name.
        @param regex: boolean representing if the pattern is a regular
                      expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
                      in a set or not
        @param ignorecase: boolean representing whether the search is
                    case-insensitive or not
        @return: depending on the value of param 'all', either a set of
                      matched items or the first matched item
        """
        if all:
            retset = set()

        # Loop through processes.
        for item in self.results["behavior"]["processes"]:
            # Check if there's a process name filter.
            if process and item["process_name"] != process:
                continue

            # Loop through API calls.
            for call in item["calls"]:
                r = self.check_argument_call(call, pattern, name, api, category, regex, all, ignorecase)
                if r:
                    if all:
                        retset.update(r)
                    else:
                        return r

        if all and len(retset) > 0:
            return retset

        return None

    def check_threatfox(self, searchterm: str):
        if not integrations_conf.abusech.threatfox or not integrations_conf.abusech.apikey:
            return
        try:
            response = requests.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_ioc", "search_term": searchterm,  "exact_match": True},
                headers={"Auth-Key": integrations_conf.abusech.apikey, "User-Agent": "CAPE Sandbox"},
            )
            return response.json()
        except Exception as e:
            log.error("ThreatFox error: %s", str(e))

    def check_dnsbbl(self, domain: str):
        """
        https://en.wikipedia.org/wiki/Domain_Name_System_blocklist
        @param domain: domain to check in black list
        """
        # Never from here: this resolves the SAMPLE's domain from Dom0, on
        # the lab's own uplink. CAPE runs it from an analysis host that is
        # meant to; a sandbox's hypervisor is not.
        if not dnsbl_servers:
            return False, None
        try:
            ip_address = socket.gethostbyname(domain)
            for server in dnsbl_servers:
                query = ".".join(reversed(str(ip_address).split("."))) + "." + server
                with suppress(socket.error):
                    threading.Thread(target=socket.gethostbyname, args=(query,)).start()
                    return True, server  # Found blacklisted server
            return False, None  # No blacklisted server found
        except socket.gaierror:
            return "Invalid domain or IP address.", None

    def check_ip(self, pattern, regex=False, all=False):
        """Checks for an IP address being contacted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
            expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
            in a set or not
        @return: depending on the value of param 'all', either a set of
            matched items or the first matched item
        """

        if all:
            retset = set()

        if "network" not in self.results:
            return None

        hosts = self.results["network"].get("hosts")
        if not hosts:
            return None

        for item in hosts:
            ret = self._check_value(pattern=pattern, subject=item["ip"], regex=regex, all=all, ignorecase=False)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return item["ip"]

        if all and len(retset) > 0:
            return retset

        return None

    def check_domain(self, pattern, regex=False, all=False):
        """Checks for a domain being contacted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
            expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
            in a set or not
        @return: depending on the value of param 'all', either a set of
            matched items or the first matched item
        """

        if all:
            retset = set()

        if "network" not in self.results:
            return None

        domains = self.results["network"].get("domains")
        if not domains:
            return None

        for item in domains:
            ret = self._check_value(pattern=pattern, subject=item["domain"], regex=regex, all=all)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return item["domain"]

        if all and len(retset) > 0:
            return retset

        return None

    def check_url(self, pattern, regex=False, all=False):
        """Checks for a URL being contacted.
        @param pattern: string or expression to check for.
        @param regex: boolean representing if the pattern is a regular
            expression or not and therefore should be compiled.
        @param all: boolean representing if all results should be returned
            in a set or not
        @return: depending on the value of param 'all', either a set of
            matched items or the first matched item
        """

        if all:
            retset = set()

        if "network" not in self.results:
            return None

        httpitems = self.results["network"].get("http")
        if not httpitems:
            return None
        for item in httpitems:
            ret = self._check_value(pattern=pattern, subject=item["uri"], regex=regex, all=all, ignorecase=False)
            if ret:
                if all:
                    retset.update(ret)
                else:
                    return item["uri"]

        if all and len(retset) > 0:
            return retset

        return None

    def get_initial_process(self):
        """Obtains the initial process information
        @return: dict containing initial process information or None
        """

        if (
            "behavior" not in self.results
            or "processes" not in self.results["behavior"]
            or not len(self.results["behavior"]["processes"])
        ):
            return None

        return self.results["behavior"]["processes"][0]

    def get_environ_entry(self, proc, env_name):
        """Obtains environment entry from process
        @param proc: Process to inspect
        @param env_name: Name of environment entry
        @return: value of environment entry or None
        """
        if not proc or env_name not in proc.get("environ", {}):
            return None

        return proc["environ"][env_name]

    def get_argument(self, call, name):
        """Retrieves the value of a specific argument from an API call.
        @param call: API call object.
        @param name: name of the argument to retrieve.
        @return: value of the required argument.
        """
        # Check if the call passed to it was cached already.
        # If not, we can start caching it and store a copy converted to a dict.
        if call is not self._current_call_cache:
            self._current_call_cache = call
            self._current_call_dict = {argument["name"]: argument["value"] for argument in call["arguments"]}

        # Return the required argument.
        if name in self._current_call_dict:
            return self._current_call_dict[name]

        return None

    def get_name_from_pid(self, pid):
        """Retrieve a process name from a supplied pid. Windows and Linux give a
        PID out again: of several processes that had it, the one that had it at
        the call being looked at, and after the calls the names of them all.
        @param pid: a Process PID observed in the analysis
        @return: basestring name of the process or None
        """
        if isinstance(pid, str) and pid.isdigit():
            pid = int(pid)
        if not pid:
            return None
        found = [p for p in self.results.get("behavior", {}).get("processes", []) if p["process_id"] == pid]
        names = list(dict.fromkeys(p["process_name"] for p in found))
        if len(names) < 2:
            return names[0] if names else None
        if self.call is None:
            return " or ".join(map(str, names))
        now = float(self.call.get("timestamp") or 0)
        # In the order they started. One made by this very call starts after it
        there = [p for p in found if (p.get("exited_ts") or now) >= now] or found
        return ([p for p in there if (p.get("started_ts") or 0) <= now] or there[:1])[-1]["process_name"]

    # Where a Windows guest's own programs are, by the kernel's name of the file
    INSTALLED = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")
    _written = (None, frozenset())

    def is_installed_program(self, process, names):
        """Whether `process` is a program of the guest's own that is called
        one of `names` (in lower case): for a signature that leaves some
        programs out. By its name alone a sample called winword.exe was left
        out as Office. So the file has to be where programs are installed, none
        that this run wrote, and the process none the sample's code got into
        (_taken). One that was only started for the sample is still its own.
        @param process: the process, as `on_call` is given it.
        @param names: names of files, in lower case.
        """
        path = (process.get("module_path") or "").lower()
        if path.rpartition("\\")[2] not in names or not path.startswith(self.INSTALLED):
            return False
        seqids, pids = self._taken()
        if process.get("seqid") in seqids or process.get("process_id") in pids:
            return False
        files = self.results.get("behavior", {}).get("summary", {}).get("write_files") or []
        if Signature._written[0] is not files:      # once for all signatures of a report
            Signature._written = (files, frozenset(f.lower() for f in files))
        return path not in Signature._written[1]

    _of_report = (None, None)

    def _taken(self):
        """(seqids, PIDs where nobody knew the seqid) of the processes that
        code of the sample's was put into. Not a browser's child that the
        browser itself wrote into: the same program, and not taken either."""
        split = self.results.get("trace_split")
        if Signature._of_report[0] is not split or split is None:      # once for all signatures of a report
            put = [f for name in ("followed", "into_own") for f in (split or {}).get(name) or () if not f.get("started")]
            programs = {p.get("seqid"): (p.get("module_path") or "").lower()
                        for p in self.results.get("behavior", {}).get("processes", [])} if put else {}
            seqids, pids, before = set(), set(), None
            while before != (len(seqids), len(pids)):
                before = len(seqids), len(pids)
                for f in put:
                    source, target = f.get("seqid"), f.get("target_seqid")
                    if target is None:
                        pids.add(f.get("target_pid"))
                    elif source is None or source in seqids or not programs.get(source) or programs[source] != programs.get(target):
                        seqids.add(target)
            Signature._of_report = split, (seqids, pids)
        return Signature._of_report[1]

    def get_raw_argument(self, call, name):
        """Retrieves the raw value of a specific argument from an API call.
        @param call: API call object.
        @param name: name of the argument to retrieve.
        @return: value of the requried argument.
        """
        # Check if the call passed to it was cached already.
        # If not, we can start caching it and store a copy converted to a dict.
        if call is not self._current_call_raw_cache:
            self._current_call_raw_cache = call
            self._current_call_raw_dict = {
                argument["name"]: argument["raw_value"] for argument in call["arguments"] if "raw_value" in argument
            }

        # Return the required argument.
        if name in self._current_call_raw_dict:
            return self._current_call_raw_dict[name]

        return None

    def check_suricata_alerts(self, pattern, blacklist=None):
        """Check for pattern in Suricata alert signature
        @param pattern: string or expression to check for.
        @return: True/False
        """
        if blacklist is None:
            blacklist = []
        res = False
        if isinstance(self.results.get("suricata", {}), dict):
            for alert in self.results.get("suricata", {}).get("alerts", []):
                sid = alert.get("sid", 0)
                if (sid not in self.banned_suricata_sids and sid not in blacklist) and re.findall(
                    pattern, alert.get("signature", ""), re.I
                ):
                    res = True
                    break
        return res

    MAX_CALL_MARKS = 100

    def mark_call(self, *args, **kwargs):
        """Mark the current call as explanation as to why this signature matched."""

        mark = {
            "type": "call",
            "pid": self.pid,
            "cid": self.cid,
        }
        # `cid` counts the calls of one process, and a PID can have been several
        if self.seqid is not None:
            mark["seqid"] = self.seqid

        if args or kwargs:
            log.warning("You have provided extra arguments to the mark_call() method which does not support doing so.")

        # The first MAX_CALL_MARKS calls are the explanation; the rest are
        # counted. A signature that marks every call of a hot API wrote
        # 56 534 marks into one report (encrypted_ioc on a RAT hashing its
        # traffic, 2026-11-12); `call_marks` in as_result is the total.
        self.call_marks = getattr(self, "call_marks", 0) + 1
        if self.call_marks > self.MAX_CALL_MARKS:
            return
        self.data.append(mark)

    def add_match(self, process, type, match):
        """Adds a match to the signature data.
        @param process: The process triggering the match.
        @param type: The type of matching data (ex: 'api', 'mutex', 'file', etc.)
        @param match: Value or array of values triggering the match.
        """
        signs = []
        if isinstance(match, list):
            signs.extend({"type": type, "value": item} for item in match)
        else:
            signs.append({"type": type, "value": match})

        process_summary = None
        if process:
            process_summary = {"process_name": process["process_name"], "process_id": process["process_id"],
                               "seqid": process.get("seqid")}

        self.new_data.append({"process": process_summary, "signs": signs})

    def has_matches(self) -> bool:
        """Returns true if there is matches (data is not empty)
        @return: boolean indicating if there is any match registered
        """
        return len(self.new_data) > 0 or len(self.data) > 0

    def on_call(self, call, process):
        """Notify signature about API call. Return value determines
        if this signature is done or could still match.
        @param call: logged API call.
        @param process: process doing API call.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def on_complete(self):
        """Evented signature is notified when all API calls are done.
        @return: Match state.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def run(self):
        """Start signature processing.
        @param results: analysis results.
        @raise NotImplementedError: this method is abstract.
        """
        raise NotImplementedError

    def as_result(self):
        """Properties as a dict (for results).
        @return: result dictionary.
        """
        (data, new_data), left_out = bounded(self.data, self.new_data)
        return dict(
            name=self.name,
            description=self.description,
            categories=self.categories,
            severity=self.severity,
            weight=self.weight,
            confidence=self.confidence,
            references=self.references,
            data=data,
            new_data=new_data,
            alert=self.alert,
            families=self.families,
            # Calls marked in all; `data` holds the first MAX_CALL_MARKS
            call_marks=getattr(self, "call_marks", 0),
            # Entries of `data` and `new_data` that are not here (evidence.py)
            **({"left_out": left_out} if left_out else {}),
        )
