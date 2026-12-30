import pathlib
from typing import List, Literal, NamedTuple, Optional, Protocol

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from ..drakvuf_records import procmon_variables
from ...guests import TargetOs


class YaraConfigSection(BaseModel):
    rules_directory: pathlib.Path = pathlib.Path(__file__).parent.parent.parent.absolute() / "data" / "protections-artifacts" / "yara" / "rules"


_DATA = pathlib.Path(__file__).parent.parent.parent.absolute() / "data"


class FalcoConfigSection(BaseModel):
    """Falco rules over the Linux trace (`Falco` in cape_plugin/modules.py).

    The vendored files are falcosecurity/rules at the submodule's pinned tag;
    stable and incubating only, the sandbox file's rules being both noisier and
    largely about containers. The local directory is read after them, in name
    order, so it can append to and override their lists, macros and rules.
    """
    enabled: bool = True
    rules_files: List[pathlib.Path] = [
        _DATA / "falco-rules" / "rules" / "falco_rules.yaml",
        _DATA / "falco-rules" / "rules" / "falco-incubating_rules.yaml",
    ]
    local_rules_directory: pathlib.Path = _DATA / "falco-rules-local"
    # "sample": the injected process and its descendants. "all": every
    # process, for tuning the overrides against what an idle guest does on
    # its own.
    scope: Literal["sample", "all"] = "sample"
    # At most this many alerts, each one rule in one process with its number
    # of matches; a rule's first is always there, and the coverage counts
    # every match.
    max_alerts: int = 10000
    # The variables procmon prints: the list `argv_trace` passes as
    # --procmon-envs-list. `proc.env` is unknown outside them.
    procmon_env_filter: List[str] = Field(default_factory=procmon_variables)


class CapeConfigSection(BaseModel):
    """CAPE's processing over trace.log (`cape_analysis`).

    The whole chain since 2026-11-10 (plugins/__init__.py). A section is set
    as JSON, as every section here is read:
    `SANDBOXD_POSTPROCESS_CAPE='{"scope": "all"}'`.
    """
    enabled: bool = True
    # "sample": the injected process and its descendants, which is what
    # CAPE's monitor follows and its signatures assume -- and a process one
    # of them made run code (a remote thread, an APC, a thread context set,
    # a ptrace register write) or had a broker start from a command it named
    # (a service, a scheduled task, wmic; trace_split.follow_transfers), with
    # what that one starts afterwards. "all": every process on the guest.
    scope: Literal["sample", "all"] = "sample"
    # Leave sandboxd's own launch out of the behaviour, the signatures and
    # capa, on a guest where it stays a process (GuestPaths.shell_stays): on
    # Windows the injected cmd.exe, its console host and the PING it
    # waits with (behaviour.mark_launcher). They stay in the process tree
    # and the call log. Off: they are scored as the sample, as before
    # 2026-11-12.
    skip_launcher: bool = True
    # Windows syscalls with PreviousMode Kernel: a driver's own calls, made
    # in whatever process was current. Never the sample's; off.
    kernel_syscalls: bool = False
    # Calls per process, CAPE's analysis_call_limit; 0 is no limit.
    call_limit: int = 0
    # capa over the behaviour (syscalls included), as CAPE's capa_summary.
    # Always on the sample's processes only, whatever `scope` says.
    capa: bool = True
    capa_rules: pathlib.Path = _DATA / "capa-rules"
    # CAPE's behavioural signatures over `results` (RunSignatures). The
    # directory is a checkout of CAPESandbox/community: its
    # modules/signatures and the data/ files they read. Absent, no signature
    # runs and the log says so.
    # Replace trace.log with trace.log.gz once it has been processed. The
    # raw trace is the only copy of the calls now that nothing splits it,
    # `stages._collect` never uploads a file named trace.log, and one left
    # behind keeps the job directory on Dom0 (`_remove_results`).
    compress_trace: bool = True
    signatures: bool = True
    # Signatures not run, by `name`. The default is what DRAKVUF can never
    # feed -- capemon's own anomaly events, and what it alone says of a call
    # (`Alert`, `StackPivoted`) -- and capemon's two readers of
    # the `syscall` calls syscall_origin logs, which tell a technique by
    # address range or a seen allocation; all/evasive_syscalls.py reads the
    # technique syscall_origin found. (`direct_syscall` here would be that
    # file's own signature.) `similarity_match` reads `results["similarity"]`,
    # the output of a CAPE processing module over a family database that is
    # not here, and without it raises AttributeError (its `self.ret` is never
    # set) on every job.
    signatures_disabled: List[str] = ["antisandbox_unhook", "antisandbox_suspend", "spoofs_procname",
                                      "stack_pivot", "stack_pivot_file_created", "stack_pivot_process_create",
                                      "direct_syscall_evasion", "unbacked_syscall_execution", "similarity_match"]
    community: pathlib.Path = _DATA / "cape-community"
    # The behaviour's network_map (cape_plugin/network_map.py): domains and
    # networks it leaves out, and ones it keeps whatever the exclusions say.
    # A domain is a glob that also covers every name under it; a network a
    # CIDR. None is network_map.py's default list -- the guest's own
    # libraries' traffic, by whole name, and multicast -- and [] excludes
    # nothing. A guest with a DNS suffix asks for `wpad.<suffix>`: that name
    # belongs here. What is left out is counted in network_map.filtered and
    # named in network_map.filtered_names.
    network_exclude_domains: Optional[List[str]] = None
    network_exclude_networks: Optional[List[str]] = None
    network_include_domains: List[str] = []
    network_include_networks: List[str] = []


class MemdumpConfigSection(BaseModel):
    # What compress_dumps packs into dumps.zip, uncompressed. ONE artifact,
    # so the same half gigabyte under the download path's 4 GiB entry limit
    # that max_total_extracted_size keeps (below).
    max_total_packed_size: int = 3584 * 1024 * 1024


class ExtractedConfigSection(BaseModel):
    """The bound on what compress_extracted packs into extracted.zip.

    It exists because an extracted file is chosen by the SAMPLE: its size is
    attacker-controlled, and the per-job result budget (platform config.py,
    `max_job_result_bytes`) is 8 GiB for everything a job uploads (4 until
    2026-11-03).
    """

    # 3.5 GiB since 2026-11-03 (512 MiB before), the operator's decision when
    # DRAKVUF's per-trace extraction cap went to 4 GiB. Everything under this
    # is packed into ONE artifact, extracted.zip, and the download path
    # refuses an entry over 4 GiB minus 16 bytes (platform packaging.py,
    # _MAX_ENTRY), so this stays half a gigabyte under that: incompressible
    # files make the archive slightly larger than its contents, never smaller.
    max_total_extracted_size: int = 3584 * 1024 * 1024


class PostprocessingConfig(BaseSettings):
    # Prefixed, because BaseSettings reads its field names from the
    # environment case-insensitively: unprefixed, a variable called CAPE or
    # MEMDUMP in the daemon's environment would be JSON-parsed as this config,
    # and a parse failure here is not inside any plugin's exception handler.
    model_config = SettingsConfigDict(env_prefix="SANDBOXD_POSTPROCESS_")

    memdump: MemdumpConfigSection = MemdumpConfigSection()
    extracted: ExtractedConfigSection = ExtractedConfigSection()
    yara: YaraConfigSection = YaraConfigSection()
    falco: FalcoConfigSection = FalcoConfigSection()
    cape: CapeConfigSection = CapeConfigSection()


def load_postprocessing_config() -> PostprocessingConfig:
    return PostprocessingConfig()


class PostprocessContext:
    def __init__(
        self,
        analysis_dir: pathlib.Path,
        config: PostprocessingConfig,
        target_os: TargetOs,
        vlan: Optional[int] = None,
    ) -> None:
        self.analysis_dir = analysis_dir
        self.config = config
        # The clone's VLAN, which names its /24 (`egress.vlan_subnet`): what
        # the Falco rules count as the local network. None when postprocessing
        # runs outside a job, as in the tests.
        self.vlan = vlan
        # Here and not on `config`: that is a BaseSettings of daemon-wide
        # knobs, and this is the job's. It picks the procmon events that
        # build the process tree (process_tree.METHOD_PARSERS).
        self.target_os = target_os


class PostprocessFunction(Protocol):
    def __call__(self, context: PostprocessContext) -> None: ...


class PostprocessPlugin(NamedTuple):
    function: PostprocessFunction
    # Paths that are required by plugin to run
    requires: List[str]
    # Paths that are products of processing and plugin is not run when they exist
    generates: List[str]


