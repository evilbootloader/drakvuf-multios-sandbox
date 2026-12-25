# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import importlib
import inspect
import json
import logging
import os
import pkgutil
import sys
import time
import timeit
from collections import defaultdict
from contextlib import suppress

from packaging.version import Version

from . import cape_compat
from .cape_compat import CUCKOO_VERSION, add_family_detection, mapTTP
from .deadline import TimeUp, Watch
from .incomplete import module_failed, note, raised
from .scoring import calc_scoring
from .abstracts import Auxiliary, Feed, LibVirtMachinery, Machinery, Processing, Report, Signature


log = logging.getLogger(__name__)
# list, not upstream's dict: list_plugins() on a group nothing registered yet
# must leave something register_plugin can append to.
_modules = defaultdict(list)
"""
processing_cfg = Config("processing")
integrations_cfg = Config("integrations")
reporting_cfg = Config("reporting")

config_mapper = {
    "processing": processing_cfg,
    "reporting": reporting_cfg,
}
"""
# Seconds by the clock. One signature, over all the calls it is given: on real
# traces the slowest takes 0.1 (2026-12-24). All of them, counted from the start of
# the analysis: over the calls, and to their end. The child has 1800
# (timing.POSTPROCESS_BUDGET), and the report has to be written in it.
SIGNATURE_SECONDS = 30
CALLS_BY = 1350
SIGNATURES_BY = 1500
# What each of the two gets where the analysis was late before it
AT_LEAST = 60
# CAPE reads this from its blocklist config; there is none here yet.
banned_signatures = []


def import_plugin(name):
    try:
        module = importlib.import_module(name)
    except (ImportError, SyntaxError) as e:
        print(f'Unable to import plugin "{name}": {e}')
        return
    else:
        # ToDo remove for release
        try:
            load_plugins(module)
        except Exception as e:
            print(e, sys.exc_info())


def import_package(package):
    """
    Imports all modules from a given package, excluding disabled plugins and banned signatures.

    Args:
        package (module): The package from which to import modules.

    The function iterates over all modules in the specified package and imports them unless:
    - The module is a package itself.
    - The module's name is in the list of banned signatures.
    - The module is disabled according to the configuration.

    If an error occurs during the import of a module, it catches the exception and prints the error message.

    Raises:
        Exception: If an error occurs during the import of a module.
    """
    prefix = f"{package.__name__}."
    for _, name, ispkg in pkgutil.iter_modules(package.__path__, prefix):
        if ispkg:
            continue

        # Disable initialization of disabled plugins, performance++
        _, category, *_, module_name = name.split(".")
        if module_name in banned_signatures:
            log.debug("Ignoring signature: %s", module_name)
            continue
        if (
            category in config_mapper
            and module_name in config_mapper[category].fullconfig
            and not config_mapper[category].get(module_name).get("enabled", False)
        ):
            continue
        if (
            category == "processing"
            and module_name not in processing_cfg.fullconfig
            and module_name in integrations_cfg.fullconfig
            and not integrations_cfg.get(module_name).get("enabled", False)
        ):
            continue

        try:
            import_plugin(name)
        except Exception as e:
            log.exception("import_package: %s - error: %s", name, str(e))


def load_plugins(module):
    for _, value in inspect.getmembers(module):
        if inspect.isclass(value):
            if issubclass(value, Auxiliary) and value is not Auxiliary:
                register_plugin("auxiliary", value)
            elif issubclass(value, Machinery) and value is not Machinery and value is not LibVirtMachinery:
                register_plugin("machinery", value)
            elif issubclass(value, Processing) and value is not Processing:
                register_plugin("processing", value)
            elif issubclass(value, Report) and value is not Report:
                register_plugin("reporting", value)
            elif issubclass(value, Signature) and value is not Signature:
                register_plugin("signatures", value)
            elif issubclass(value, Feed) and value is not Feed:
                register_plugin("feeds", value)


def register_plugin(group, cls):
    global _modules
    group = _modules.setdefault(group, [])
    if cls not in group:
        group.append(cls)


def list_plugins(group=None):
    if group:
        return _modules[group]
    return _modules


class RunAuxiliary:
    """
    Auxiliary modules manager.

    Attributes:
        task (dict): The task information.
        machine (dict): The machine information.
        cfg (Config): Configuration for auxiliary modules.
        enabled (list): List of enabled auxiliary modules.

    Methods:
        start():
            Starts all enabled auxiliary modules.

        callback(name, *args, **kwargs):
            Executes the callback function for each enabled auxiliary module.

        stop():
            Stops all enabled auxiliary modules.
    """

    def __init__(self, task, machine):
        self.task = task
        self.machine = machine
        self.cfg = Config("auxiliary")
        self.enabled = []

    def start(self):
        auxiliary_list = list_plugins(group="auxiliary")
        if auxiliary_list:
            for module in auxiliary_list:
                try:
                    current = module()
                except Exception as e:
                    log.exception('Failed to load the auxiliary module "%s": %s', module, e)
                    return

                module_name = inspect.getmodule(current).__name__
                if "." in module_name:
                    module_name = module_name.rsplit(".", 1)[1]

                try:
                    options = self.cfg.get(module_name)
                except CuckooOperationalError:
                    log.debug("Auxiliary module %s not found in configuration file", module_name)
                    continue

                if not options.enabled:
                    continue

                current.set_task(self.task)
                current.set_machine(self.machine)
                current.set_options(options)

                try:
                    current.start()
                except NotImplementedError:
                    pass
                except Exception as e:
                    log.warning("Unable to start auxiliary module %s: %s", module_name, e)
                else:
                    log.debug("Started auxiliary module: %s", current.__class__.__name__)
                    self.enabled.append(current)

    def callback(self, name, *args, **kwargs):
        def default(*args, **kwargs):
            pass

        enabled = []
        for module in self.enabled:
            try:
                getattr(module, f"cb_{name}", default)(*args, **kwargs)
            except NotImplementedError:
                pass
            except CuckooDisableModule:
                continue
            except Exception:
                log.exception(
                    "Error performing callback %s on auxiliary module %s",
                    name,
                    module.__class__.__name__,
                    extra={"task_id": self.task["id"]},
                )

            enabled.append(module)
        self.enabled = enabled

    def stop(self):
        for module in self.enabled:
            try:
                module.stop()
            except NotImplementedError:
                pass
            except Exception as e:
                log.warning("Unable to stop auxiliary module: %s", e, exc_info=True)
            else:
                log.debug("Stopped auxiliary module: %s", module.__class__.__name__)


class RunProcessing:
    """Analysis Results Processing Engine.


    Attributes:
        task (dict): Task dictionary of the analysis to process.
        analysis_path (str): Path to the analysis results.
        cfg (Config): Configuration for processing modules.
        cuckoo_cfg (Config): General Cuckoo configuration.
        results (dict): Dictionary to store the results of the processing.

    Methods:
        process(module):
            Run a processing module.
            Args:
                module: Processing module to run.
            Returns:
                dict: Results generated by the module or None if an error occurred.

        run():
            Run all processing modules and all signatures.
            Returns:
                dict: Processing results.

    This class handles the loading and execution of the processing modules.
    It executes the enabled ones sequentially and generates a dictionary which
    is then passed over the reporting engine.
    """

    def __init__(self, context, results, options=None, logs_path=None, aux_path=None):
        """@param context: the job's PostprocessContext.
        @param options: what every module gets as `self.options` (CAPE: its
                        processing.conf section).
        @param logs_path: trace_split's per-process logs, CAPE's `logs/`.
        """
        # A str: CAPE's set_path does string surgery on it.
        self.analysis_path = str(context.analysis_dir)
        self.target_os = context.target_os
        self.options = options
        self.logs_path = str(logs_path) if logs_path is not None else None
        self.aux_path = str(aux_path) if aux_path is not None else None
        #self.cfg = processing_cfg
        #self.integrations_cfg = integrations_cfg
        #self.cuckoo_cfg = Config()
        self.results = results
        #task_opts = task.get("_options_parsed")
        #if not isinstance(task_opts, dict):
        #    task_opts = get_options(task.get("options"))
        #self.minproc = option_dict_enabled(task_opts, "minproc")

    def process(self, module):
        """Run a processing module.
        @param module: processing module to run.
        @return: results generated by module.
        """
        # Initialize the specified processing module.
        try:
            current = module(self.results)
        except Exception as e:
            log.exception('Failed to load the processing module "%s": %s', module, e)
            module_failed(self.results, module.key, e)
            return

        # Extract the module name.
        module_name = inspect.getmodule(current).__name__
        if "." in module_name:
            module_name = module_name.rsplit(".", 1)[1]

        """
        try:
            options = self.cfg.get(module_name)
        except CuckooOperationalError:
            try:
                options = self.integrations_cfg.get(module_name)
            except CuckooOperationalError:
                log.debug("Processing module %s not found in configuration file", module_name)
                return None
        """

        # ALWAYS ENABLED 
        #if not options.enabled:
        #    return None

        # Check if the module is platform specific (e.g. strace) to prevent
        # processing errors.
        platform = self.target_os
        current.set_platform(platform)
        """
        if getattr(options, "platform", None) and options.platform != platform:
            log.debug("Plugin %s not compatible with platform: %s", module_name, platform)
            return None
        """
        # Give it path to the analysis results.
        current.set_path(self.analysis_path)
        # set_path points logs_path at <analysis>/logs, CAPE's layout; here
        # the per-process logs are trace_split's, wherever the caller put them.
        if self.logs_path is not None:
            current.logs_path = self.logs_path
        if self.aux_path is not None:
            current.aux_path = self.aux_path
        # Give it the analysis task object.
        #current.set_task(self.task)
        # Give it the options from the relevant processing.conf section.
        current.set_options(self.options)

        try:
            # Run the processing module and retrieve the generated data to be
            # appended to the general results container.
            log.debug('Executing processing module "%s" on analysis at "%s"', current.__class__.__name__, self.analysis_path)
            pretime = timeit.default_timer()
            data = current.run()
            timediff = timeit.default_timer() - pretime
            self.results["statistics"]["processing"].append({"name": current.__class__.__name__, "time": round(timediff, 3)})

            # If succeeded, return they module's key name and the data to be
            # appended to it.
            return {current.key: data}
        except Exception as e:
            log.exception('Failed to run the processing module "%s": %s', current.__class__.__name__, e)
            module_failed(self.results, module.key, e)
        """
        except CuckooDependencyError as e:
            log.warning('The processing module "%s" has missing dependencies: %s', current.__class__.__name__, e)
        except CuckooProcessingError as e:
            log.warning('The processing module "%s" returned the following error: %s', current.__class__.__name__, e)
        """

        return None

    def run(self):
        """Run all processing modules and all signatures.
        @return: processing results.
        """
        # Always there, empty when every module ran
        self.results["statistics"].setdefault("processing_failures", [])

        # Used for cases where we need to add time of execution between modules
        self.results["temp_processing_stats"] = {}
        # Order modules using the user-defined sequence number.
        # If none is specified for the modules, they are selected in
        # alphabetical order.
        processing_list = list_plugins(group="processing")

        # If no modules are loaded, return an empty dictionary.
        if processing_list:
            processing_list.sort(key=lambda module: module.order)

            # Run every loaded processing module.
            for module in processing_list:
                result = self.process(module)
                # If it provided some results, append it to the big results container.
                if result:
                    self.results.update(result)
        else:
            log.info("No processing modules loaded")

        # Add temp_processing stats to global processing stats
        if self.results["temp_processing_stats"]:
            for plugin_name in self.results["temp_processing_stats"]:
                self.results["statistics"]["processing"].append(
                    {"name": plugin_name, "time": self.results["temp_processing_stats"][plugin_name].get("time", 0)}
                )

        del self.results["temp_processing_stats"]

        # For correct error log on webgui, NO LOGS RIGHT NOW IN DRAKVUF
        logs = os.path.join(self.analysis_path, "logs")
        if os.path.exists(logs):
            for file_name in os.listdir(logs):
                file_path = os.path.join(logs, file_name)

                if os.path.isdir(file_path):
                    continue
                # Skipping the current log file if it's too big.
                """
                if os.stat(file_path).st_size > self.cuckoo_cfg.processing.analysis_size_limit:
                    # self.results is a dict, so the hasattr("debug") guard that used to
                    # sit here was always False and the append always ran. Kept as-is:
                    # "debug" not in self.results would start dropping these errors once
                    # anything else had already written to results["debug"].
                    self.results.setdefault("debug", {}).setdefault("errors", []).append(
                        f"Behavioral log {file_name} too big to be processed, skipped. Increase analysis_size_limit in cuckoo.conf"
                    )
                    continue
                """
        else:
            log.info("Logs folder doesn't exist, maybe something with with analyzer folder, any change?")

        return self.results


class RunSignatures:
    """
    RunSignatures is responsible for executing and managing the lifecycle of signatures during an analysis task.
    It initializes, filters, and runs both evented and non-evented signatures, applying overlays and handling
    signature-specific logic.

    Attributes:
        task (dict): The analysis task information.
        results (dict): The results of the analysis.
        ttps (list): List of TTPs (Tactics, Techniques, and Procedures) identified.
        mbcs (dict): Dictionary of MBCs (Malware Behavior Catalog) identified.
        cfg_processing (Config): Configuration for processing.
        analysis_path (str): Path to the analysis results.
        signatures (list): List of initialized signature instances.
        evented_list (list): List of evented signatures.
        non_evented_list (list): List of non-evented signatures.
        api_sigs (dict): Cache of signatures to call per API name.
        call_always (set): Set of signatures that should always be called.
        call_for_api (defaultdict): Signatures interested in specific API calls.
        call_for_cat (defaultdict): Signatures interested in specific categories.
        call_for_processname (defaultdict): Signatures interested in specific process names.

    Methods:
        _should_load_signature(signature): Determines if a signature should be loaded.
        _load_overlay(): Loads overlay data from a JSON file.
        _apply_overlay(signature, overlay): Applies overlay attributes to a signature.
        _check_signature_version(current): Checks if the signature version is compatible.
        _check_signature_platform(signature): Checks if the signature is compatible with the platform.
        process(signature): Runs a single signature and returns the matched result.
        run(test_signature=False): Runs all evented and non-evented signatures, optionally testing a specific signature.
    """

    def __init__(self, context, results, began=None):
        """@param context: the job's PostprocessContext.
        @param began: time.monotonic() when the analysis began: now, if not given."""
        self.began = time.monotonic() if began is None else began
        self.watch = Watch()
        # Seconds -> the names of the signatures stopped at that limit
        self.stopped = {}
        # CAPE's task dict, as far as this class reads it. `platform` is
        # matched against the signature's module path (modules.signatures.
        # windows / .linux), so Ubuntu and Android are both "linux".
        self.task = {
            "id": context.analysis_dir.name,
            "platform": "windows" if context.target_os.value == "windows" else "linux",
        }
        self.results = results
        self.ttps = []
        # Mirrors self.ttps as (ttp, signature) pairs so de-duplication does not
        # have to linearly scan a growing list of dicts.
        self._seen_ttps = set()
        self.mbcs = {}
        self.analysis_path = str(context.analysis_dir)

        # Gather all enabled & up-to-date Signatures.
        self.signatures = []
        disabled = set(getattr(context.config.cape, "signatures_disabled", ()) or ())
        for signature in list_plugins(group="signatures"):
            if signature.name in disabled:
                continue
            if self._should_load_signature(signature):
                # Initialize them all
                try:
                    self.signatures.append(signature(self.results))
                except Exception as exc:
                    log.error("failed to initialize signature %s: %s", signature.__name__, exc)

        overlay = self._load_overlay()
        log.debug("Applying signature overlays for signatures: %s", ", ".join(overlay))
        for signature in self.signatures:
            self._apply_overlay(signature, overlay)

        self.evented_list = []
        self.non_evented_list = []
        try:
            for sig in self.signatures:
                if sig.evented:
                    # This is to confirm that the evented signature has its own on_call function, which is required
                    # https://capev2.readthedocs.io/en/latest/customization/signatures.html#evented-signatures
                    if sig.on_call.__module__ != Signature.on_call.__module__:
                        if (
                            not sig.filter_analysistypes
                            or self.results.get("target", {}).get("category") in sig.filter_analysistypes
                        ):
                            self.evented_list.append(sig)

                if sig not in self.evented_list:
                    self.non_evented_list.append(sig)
        except Exception as e:
            print("RunSignatures: ", e)

        # Cache of signatures to call per API name.
        self.api_sigs = {}

        # Prebuild a list of signatures that *may* be interested
        self.call_always = set()
        self.call_for_api = defaultdict(set)
        self.call_for_cat = defaultdict(set)
        self.call_for_processname = defaultdict(set)
        for sig in self.evented_list:
            if not sig.filter_apinames and not sig.filter_categories and not sig.filter_processnames:
                self.call_always.add(sig)
                continue
            for api in sig.filter_apinames:
                self.call_for_api[api].add(sig)
            for cat in sig.filter_categories:
                self.call_for_cat[cat].add(sig)
            for proc in sig.filter_processnames:
                self.call_for_processname[proc].add(sig)
            if not sig.filter_apinames:
                self.call_for_api["any"].add(sig)
            if not sig.filter_categories:
                self.call_for_cat["any"].add(sig)
            if not sig.filter_processnames:
                self.call_for_processname["any"].add(sig)

        # Loop invariants for the evented dispatch loop. These buckets are built
        # once here and never mutated afterwards, so the per-call code can read
        # them directly instead of rebuilding the union on every API call.
        self._any_api = frozenset(self.call_for_api.get("any", ()))
        self._any_cat = frozenset(self.call_for_cat.get("any", ()))
        # Which side of a call each evented signature reads (Signature.
        # kernel_calls): the kernel-side calls, keyed `syscall`, or the
        # apimon/libmon ones, keyed `api`. The buckets above hold both kinds,
        # by the one name each side has.
        self.kernel_sigs = frozenset(sig for sig in self.evented_list if getattr(sig, "kernel_calls", False))
        self.api_side_sigs = frozenset(self.evented_list) - self.kernel_sigs

    def _add_ttps(self, signature):
        """Record a signature's TTPs, skipping pairs already recorded."""
        for ttp in signature.ttps:
            key = (ttp, signature.name)
            if key in self._seen_ttps:
                continue
            self._seen_ttps.add(key)
            self.ttps.append({"ttp": ttp, "signature": signature.name})

    def _should_load_signature(self, signature):
        """Should the given signature be enabled for this analysis?"""
        if not signature.enabled or signature.name is None:
            return False

        if not self._check_signature_version(signature):
            return False

        if not self._check_signature_platform(signature):
            return False

        return True

    def _load_overlay(self):
        """Loads overlay data from a json file.
        See example in data/signature_overlay.json
        """
        filename = os.path.join(cape_compat.CUCKOO_ROOT, "data", "signature_overlay.json")

        with suppress(IOError):
            with open(filename) as fh:
                odata = json.load(fh)
                return odata
        return {}

    def _apply_overlay(self, signature, overlay):
        """Applies the overlay attributes to the signature object."""
        if signature.name in overlay:
            attrs = overlay[signature.name]
            for attr, value in attrs.items():
                setattr(signature, attr, value)

    def _check_signature_version(self, current):
        """Check signature version.
        @param current: signature class/instance to check.
        @return: check result.
        """
        # Since signatures can hardcode some values or checks that might
        # become obsolete in future versions or that might already be obsolete,
        # I need to match its requirements with the running version of Cuckoo.
        version = CUCKOO_VERSION.split("-", 1)[0]
        sandbox_version = Version(version)

        # If provided, check the minimum working Cuckoo version for this signature.
        if current.minimum:
            try:
                # If the running Cuckoo is older than the required minimum version, skip this signature.
                if sandbox_version < Version(current.minimum.split("-", 1)[0]):
                    log.debug(
                        'You are running an older incompatible version of Cuckoo, the signature "%s" requires minimum version %s',
                        current.name,
                        current.minimum,
                    )
                    return None
            except ValueError:
                log.debug("Wrong minor version number in signature %s", current.name)
                return None

        # If provided, check the maximum working Cuckoo version for this  signature.
        if current.maximum:
            try:
                # If the running Cuckoo is newer than the required maximum version, skip this signature.
                if sandbox_version > Version(current.maximum.split("-", 1)[0]):
                    log.debug(
                        'You are running a newer incompatible version of Cuckoo, the signature "%s" requires maximum version %s',
                        current.name,
                        current.maximum,
                    )
                    return None
            except ValueError:
                log.debug("Wrong major version number in signature %s", current.name)
                return None

        return True

    def _check_signature_platform(self, signature):
        module = inspect.getmodule(signature).__name__
        platform = self.task.get("platform") or ""

        if platform in module:
            return True

        if ".all." in module:
            return True

        if "custom" in module:
            return True

        return False

    def process(self, signature):
        """Run a signature.
        @param signature: signature to run.
        @return: matched signature.
        """
        # Skip signature processing if there are no results.
        if not self.results:
            return

        # Give it path to the analysis results.
        signature.set_path(self.analysis_path)
        log.debug('Running signature "%s"', signature.name)

        try:
            # Run the signature and if it gets matched, extract key information
            # from it and append it to the results container.
            pretime = timeit.default_timer()
            data = self.watch.run(SIGNATURE_SECONDS, signature.run)
            timediff = timeit.default_timer() - pretime
            self.results["statistics"]["signatures"].append(
                {
                    "name": signature.name,
                    "time": round(timediff, 3),
                }
            )

            if data:
                log.debug('Analysis matched signature "%s"', signature.name)
                # Return information on the matched signature.
                return signature.as_result()
        except (KeyError, TypeError, AttributeError) as e:
            log.debug('Failed to run signature "%s": %s', signature.name, e)
            self._failed(signature, "run", e)
        except NotImplementedError:
            return None
        except TimeUp as e:
            self._out_of_time(signature, "run", e)
        except Exception as e:
            log.exception('Failed to run signature "%s": %s', signature.name, e)
            self._failed(signature, "run", e)

        return None

    def _out_of_time(self, signature, stage, error):
        """Stopped: said once in `incomplete`, at the end (_run), for all of them."""
        log.warning('Signature "%s" (%s) %s', signature.name, stage, error)
        self._failed(signature, stage, error)
        names = self.stopped.setdefault(SIGNATURES_BY if self.watch.over() else SIGNATURE_SECONDS, [])
        if signature.name not in names:
            names.append(signature.name)

    def _failed(self, signature, stage, error):
        """A signature whose `run` or `on_complete` raised did not say "no
        match": it said nothing. Into `statistics.signature_failures`, beside
        the on_call failures, with where it stopped."""
        self.results["statistics"].setdefault("signature_failures", []).append(
            {"name": signature.name, "stage": stage, **raised(error)})

    def run(self, test_signature: str = False):
        """Run the signatures, each of them under its time limit."""
        with self.watch:
            self._run(test_signature)
        for limit, names in self.stopped.items():
            some = ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")
            note(self.results, f"what the signatures look for that were stopped: {some}",
                 f"their time was up, {'each its own' if limit == SIGNATURE_SECONDS else 'that of all together'} (seconds); "
                 "what they had found by then counts", limit, len(names))

    def _run(self, test_signature: str = False):
        """Run evented signatures.
        test_signature: signature name, Ex: cape_detected_threat, to test unique signature
        """

        # This will contain all the matched signatures.
        matched = []
        stats = {}
        # Always there, empty when every signature ran: what failed, and where
        self.results["statistics"]["signature_failures"] = []

        if test_signature:
            self.evented_list = next((sig for sig in self.evented_list if sig.name == test_signature), [])
            self.non_evented_list = next((sig for sig in self.non_evented_list if sig.name == test_signature), [])
            if not isinstance(self.evented_list, list):
                self.evented_list = [self.evented_list]
            if not isinstance(self.non_evented_list, list):
                self.non_evented_list = [self.non_evented_list]

        if self.evented_list and "behavior" in self.results:
            log.debug("Running %d evented signatures", len(self.evented_list))
            for sig in self.evented_list:
                stats[sig.name] = 0
                if sig == self.evented_list[-1]:
                    log.debug("\t `-- %s", sig.name)
                else:
                    log.debug("\t |-- %s", sig.name)

            # One table of the processes' open files for all the signatures that
            # keep one (drakvuf_utils.FdTable): they are given the same calls
            tables = [sig.fds for sig in self.evented_list if hasattr(getattr(sig, "fds", None), "share")]
            for table in tables[1:]:
                table.share(tables[0])

            call_failures = defaultdict(int)
            # Iterate calls and tell interested signatures about them.
            evented_set = set(self.evented_list)
            always = frozenset(evented_set.intersection(self.call_always))
            self.watch.end = max(self.began + CALLS_BY, time.monotonic() + AT_LEAST)
            stopped, ended = set(), False
            for proc in self.results["behavior"]["processes"]:
                if ended or self.watch.over():
                    ended = True
                    break
                # sandboxd's own launch (behaviour.mark_launcher)
                if proc.get("launcher"):
                    continue
                process_name = proc["process_name"]
                process_id = proc["process_id"]
                calls = proc.get("calls", [])
                sigs = evented_set.intersection(
                    self.call_for_processname.get("any", set()).union(self.call_for_processname.get(process_name, set()))
                )
                # The resulting signature set depends only on (api, category), a
                # small bounded domain, while this loop runs once per API call -
                # commonly hundreds of thousands of times. Memoise it. The cache
                # has to be dropped per process because `sigs` is process-dependent.
                self.api_sigs.clear()

                for idx, call in enumerate(calls):
                    if self.watch.over():
                        ended = True
                        break
                    api = call.get("api")
                    kernel = not api
                    if kernel:
                        # syscall, procmon, filetracer, unixsocketmon...:
                        # only for the signatures that read that side.
                        api = call.get("syscall") if self.kernel_sigs else None
                        if not api:
                            continue
                    key = (api, call.get("category"), kernel)
                    call_sigs = self.api_sigs.get(key)
                    if call_sigs is None:
                        cat = key[1]
                        call_sigs = sigs.intersection(self.call_for_api.get(api, frozenset()).union(self._any_api))
                        call_sigs.intersection_update(self.call_for_cat.get(cat, frozenset()).union(self._any_cat))
                        call_sigs.update(always)
                        call_sigs.intersection_update(self.kernel_sigs if kernel else self.api_side_sigs)
                        call_sigs = frozenset(call_sigs)
                        self.api_sigs[key] = call_sigs

                    for sig in call_sigs:
                        # Setting signature attributes per call
                        sig.cid = idx
                        sig.call = call
                        sig.pid = process_id

                        if sig.matched or sig in stopped:
                            continue
                        pretime = timeit.default_timer()
                        try:
                            result = self.watch.run(SIGNATURE_SECONDS - stats[sig.name], sig.on_call, call, proc)
                        except NotImplementedError:
                            result = False
                        except TimeUp as e:
                            result = False
                            if self.watch.over():
                                ended = True
                            else:
                                stopped.add(sig)
                                self._out_of_time(sig, "on_call", e)
                        except Exception as e:
                            # Once per signature and exception type: a
                            # signature that cannot read DRAKVUF's form of a
                            # call fails on every such call.
                            key = (sig.name, type(e).__name__)
                            if key not in call_failures:
                                        tb = e.__traceback__

                                        while tb.tb_next:
                                            tb = tb.tb_next

                                        log.warning(
                                            "Signature %s failed at %s:%d: %s: %s",
                                            sig.name,
                                            tb.tb_frame.f_code.co_filename,
                                            tb.tb_lineno,
                                            type(e).__name__,
                                            e
                                        )
                                #log.warning("Signature %s failed on a call: %s: %s",
                                #            sig.name, type(e).__name__, e)
                            call_failures[key] += 1
                            result = False
                        # A call that raised took its time as well
                        stats[sig.name] += timeit.default_timer() - pretime
                        # Many calls, none of them long enough for the timer
                        if stats[sig.name] > SIGNATURE_SECONDS and sig not in stopped and not result:
                            stopped.add(sig)
                            self._out_of_time(sig, "on_call", TimeUp("stopped, its time was up"))

                        if result:
                            if hasattr(sig, "on_complete"):
                                log.debug("Signature: %s is matched! on_complete won't be executed!", sig.name)
                            if hasattr(sig, "ttps"):
                                self._add_ttps(sig)
                            if hasattr(sig, "mbcs"):
                                self.mbcs[sig.name] = sig.mbcs
                            sig.matched = True

            if ended:
                note(self.results, "the calls the signatures were given",
                     "looking at them was ended for its time (seconds)", CALLS_BY)
            # What still misreads DRAKVUF's form of a call, for the report.
            self.results["statistics"].setdefault("signature_failures", []).extend(
                {"name": name, "error": error, "stage": "on_call", "calls": count}
                for (name, error), count in sorted(call_failures.items()))

            # Call the stop method on all remaining instances: one stopped on a
            # call too, what it had seen before the call that took so long counts
            self.watch.end = max(self.began + SIGNATURES_BY, time.monotonic() + AT_LEAST)
            for sig in self.evented_list:
                if sig.matched:
                    continue

                # Give it the path to the analysis results folder.
                sig.set_path(self.analysis_path)
                try:
                    pretime = timeit.default_timer()
                    result = self.watch.run(SIGNATURE_SECONDS, sig.on_complete)
                    timediff = timeit.default_timer() - pretime
                    stats[sig.name] += timediff
                except NotImplementedError:
                    continue
                except (KeyError, TypeError, AttributeError) as e:
                    log.debug('Failed to run signature "%s": %s', sig.name, e)
                    self._failed(sig, "on_complete", e)
                except TimeUp as e:
                    self._out_of_time(sig, "on_complete", e)
                except Exception as e:
                    log.exception('Failed run on_complete() method for signature "%s": %s', sig.name, e)
                    self._failed(sig, "on_complete", e)
                    continue
                else:
                    if result and not sig.matched:
                        matched.append(sig.as_result())
                        if hasattr(sig, "ttps"):
                            self._add_ttps(sig)
                        if hasattr(sig, "mbcs"):
                            self.mbcs[sig.name] = sig.mbcs

        # Link this into the results already at this point, so non-evented signatures can use it
        self.results["signatures"] = matched

        # Add in statistics for evented signatures that took at least some time
        for key, value in stats.items():
            if value:
                self.results["statistics"]["signatures"].append({"name": key, "time": round(value, 3)})
        self.watch.end = max(self.began + SIGNATURES_BY, time.monotonic() + AT_LEAST)
        # Compat loop for old-style (non evented) signatures.
        if self.non_evented_list:
            if hasattr(self.non_evented_list, "sort"):
                self.non_evented_list.sort(key=lambda sig: sig.order)
            else:
                # for testing single signature with process.py
                self.non_evented_list = [self.non_evented_list]
            log.debug("Running non-evented signatures")

            for signature in self.non_evented_list:
                if (
                    not signature.filter_analysistypes
                    or self.results.get("target", {}).get("category") in signature.filter_analysistypes
                ):
                    match = self.process(signature)
                    # If the signature is matched, add it to the list.
                    if match and not signature.matched:
                        if hasattr(signature, "ttps"):
                            self._add_ttps(signature)
                        if hasattr(signature, "mbcs"):
                            self.mbcs[signature.name] = signature.mbcs
                        signature.matched = True

        for signature in self.signatures:
            if not signature.matched:
                continue
            log.debug('Analysis matched signature "%s"', signature.name)
            signature.matched = True
            matched.append(signature.as_result())

        # Sort the matched signatures by their severity level.
        matched.sort(key=lambda key: key["severity"])

        malscore, malstatus = calc_scoring(self.results, matched)

        self.results["malscore"] = malscore
        self.results["ttps"] = mapTTP(self.ttps, self.mbcs)
        self.results["malstatus"] = malstatus

        # Make a best effort detection of malware family name (can be updated later by re-processing the analysis)
        if (
            self.results.get("malfamily_tag", "") != "Yara"
        ):
            for match in matched:
                if match.get("families"):
                    add_family_detection(self.results, match["families"][0], "Behavior", "")
                    break


class RunReporting:
    """
    Reporting Engine.
    Engine and passes it over to the reporting modules before executing them.
    Attributes:
        task (dict): The analysis task object.
        results (dict): The analysis results dictionary.
        analysis_path (str): The path to the analysis results folder.
        cfg (dict): The reporting configuration.
        reprocess (bool): Flag indicating if reprocessing is required.
        reporting_errors (int): Counter for reporting module errors.
    Methods:
        process(module):
            Runs a single reporting module.
            Args:
                module (module): The reporting module to run.
        run():
            Generates all reports.
            Returns:
                int: A count of the reporting module errors.
    """

    def __init__(self, task, results, reprocess=False):
        """@param analysis_path: analysis folder path."""
        self.task = task

        if results.get("pefiles"):
            for pe in results["pefiles"].values():
                with suppress(Exception):
                    pe.close()
            del results["pefiles"]

        # remove unwanted/duplicate information from reporting
        for process in results["behavior"]["processes"]:
            # Reprocessing and Behavior set from json file. This is a per-process
            # condition, so skip this process rather than abandoning the loop and
            # leaving the remaining ParseProcessLog instances unconverted.
            if isinstance(process["calls"], list) and type(process["calls"]).__name__ != "ParseProcessLog":
                continue
            process["calls"].begin_reporting()
            # required to convert object to list
            process["calls"] = list(process["calls"])

        self.results = results
        self.analysis_path = os.path.join(CUCKOO_ROOT, "storage", "analyses", str(task["id"]))
        self.cfg = reporting_cfg
        self.reprocess = reprocess
        self.reporting_errors = 0

    def process(self, module):
        """Run a single reporting module.
        @param module: reporting module.
        """
        # Initialize current reporting module.
        try:
            current = module()
        except Exception as e:
            log.exception('Failed to load the reporting module "%s": %s', module, e)
            return

        # Extract the module name.
        module_name = inspect.getmodule(current).__name__
        if "." in module_name:
            module_name = module_name.rsplit(".", 1)[-1]

        try:
            options = self.cfg.get(module_name)
        except CuckooOperationalError:
            log.info("Reporting module %s not found in configuration file", module_name)
            return

        # If the reporting module is disabled in the config, skip it.
        if not options.enabled:
            return

        # Give it the path to the analysis results folder.
        current.set_path(self.analysis_path)
        # Give it the analysis task object.
        current.set_task(self.task)
        # Give it the relevant reporting.conf section.
        current.set_options(options)
        # Load the content of the analysis.conf file.
        current.cfg = AnalysisConfig(current.conf_path)
        current.reprocess = self.reprocess

        try:
            log.debug('Executing reporting module "%s"', current.__class__.__name__)
            pretime = timeit.default_timer()
            current.run(self.results)
            timediff = timeit.default_timer() - pretime
            self.results["statistics"]["reporting"].append(
                {
                    "name": current.__class__.__name__,
                    "time": round(timediff, 3),
                }
            )

        except CuckooDependencyError as e:
            log.warning('The reporting module "%s" has missing dependencies: %s', current.__class__.__name__, e)
            self.reporting_errors += 1
        except CuckooReportError as e:
            log.warning('The reporting module "%s" returned the following error: %s', current.__class__.__name__, e)
            self.reporting_errors += 1
        except Exception as e:
            log.exception('Failed to run the reporting module "%s": %s', current.__class__.__name__, e)
            self.reporting_errors += 1

    def run(self):
        """Generates all reports.

        @return a count of the reporting module errors.
        """
        # In every reporting module you can specify a numeric value that
        # represents at which position that module should be executed among
        # all the available ones. It can be used in the case where a
        # module requires another one to be already executed beforehand.

        reporting_list = list_plugins(group="reporting")

        # Return if no reporting modules are loaded.
        if reporting_list:
            reporting_list.sort(key=lambda module: module.order)

            # Run every loaded reporting module.
            for module in reporting_list:
                self.process(module)
        else:
            log.info("No reporting modules loaded")
        return self.reporting_errors


class GetFeeds:
    """
    Feed Download and Parsing Engine

    It then saves the parsed feed data to CUCKOO_ROOT/feeds/.

    Attributes:
        results (dict): A dictionary to store the results of the feed processing.

    Methods:
        process(feed):
            Processes a feed module by downloading data, modifying, and parsing it.
            Args:
                feed: The feed module to update and process.
            Returns:
                None

        run():
            Runs all enabled feed modules.
            Returns:
                None
    """

    def __init__(self, results):
        self.results = results
        self.results["feeds"] = {}

    def process(self, feed):
        """Process modules with either downloaded data directly, or by
        modifying / parsing the data within the feed module.
        @param feed: feed module to update and process
        """

        try:
            current = feed()
            log.debug('Loading feed "%s"', current.name)
        except Exception as e:
            log.exception('Failed to load feed "%s": %s', current.name, e)
            return

        if current.update():
            try:
                current.modify()
                current.run(modified=True)
                log.debug('"%s" has been updated', current.name)
            except NotImplementedError:
                current.run(modified=False)
            except Exception:
                log.exception('Failed to run feed "%s"', current.name)
                return

        self.results["feeds"][current.name] = current.get_feedpath()

    def run(self):
        """Run a feed module.
        @param module: feed module to run.
        @return None
        """
        feeds_list = list_plugins(group="feeds")
        if feeds_list:
            for feed in feeds_list:
                # If the feed is disabled, skip it.
                if feed.enabled:
                    log.debug('Running feed module "%s"', feed.name)
                    self.process(feed)
