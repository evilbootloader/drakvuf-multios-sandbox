import logging
import pathlib
from typing import Dict, Optional, Sequence

from .plugins import POSTPROCESS_PLUGINS
from .plugins.plugin_base import PostprocessContext, PostprocessPlugin, PostprocessingConfig
from ..guests import TargetOs

logger = logging.getLogger(__name__)


def check_plugin_requirements(
    analysis_dir: pathlib.Path, plugin: PostprocessPlugin
) -> bool:
    plugin_name = plugin.function.__name__
    for required_path in plugin.requires:
        if not (analysis_dir / required_path).exists():
            logger.warning(
                f"{plugin_name} won't be run because {required_path} does not exist"
            )
            return False
    for generated_path in plugin.generates:
        if (analysis_dir / generated_path).exists():
            logger.warning(
                f"{plugin_name} won't be run because {generated_path} already exists"
            )
            return False
    return True


def _error(exc: BaseException) -> str:
    """The exception as one short line of printable ASCII. Its text can quote
    the sample, and it goes on a line of the child's stdout and from there into
    the manifest, where a NUL or a lone surrogate would be refused."""
    text = str(exc)[:300]
    line = f"{type(exc).__name__}: {text}" if text else type(exc).__name__
    return line.encode("unicode_escape").decode("ascii")[:300]


def run_postprocessing(context: PostprocessContext) -> Dict[str, str]:
    """Run every plugin whose inputs exist; return those that raised, by name,
    with what they raised."""
    failed: Dict[str, str] = {}
    for plugin in POSTPROCESS_PLUGINS:
        plugin_name = plugin.function.__name__
        if not check_plugin_requirements(context.analysis_dir, plugin):
            continue
        try:
            plugin.function(context)
        except Exception as exc:
            # `MemoryError` included, and that is the point of the child's
            # RLIMIT_DATA (sandboxd/postprocessing/__main__.py): an
            # allocation that would have had the daemon OOM-killed lands
            # here instead, and the next plugin runs.
            logger.exception(f"{plugin_name} failed with uncaught exception")
            failed[plugin_name] = _error(exc)
    return failed


def postprocess_analysis_dir(
    analysis_dir: pathlib.Path, config: PostprocessingConfig, os_: TargetOs,
    vlan: Optional[int] = None, sample: Optional[pathlib.Path] = None,
    work_dir: Optional[pathlib.Path] = None, recording_cuts: Sequence[dict] = ()) -> Dict[str, str]:
    """Run every plugin whose inputs exist. Never raises.

    Returns the plugins that failed and what each raised, for the child's exit
    status and summary (`__main__.py`). Called in the postprocessing child
    since 2026-11-03 (child.py), and before that from `Analysis.run` directly.
    Postprocessing is derived data; a fault in it must not discard a completed
    trace, so what `run_postprocessing`'s per-plugin handler does not catch is
    caught here.
    """
    context = PostprocessContext(
        analysis_dir=analysis_dir,
        config=config,
        target_os=os_,
        vlan=vlan,
    )
    context.sample = sample
    context.work_dir = work_dir
    context.recording_cuts = recording_cuts
    try:
        return run_postprocessing(context)
    except Exception as exc:  # noqa: BLE001 - the trace is the result, not this
        logger.exception("postprocessing of %s aborted", analysis_dir)
        return {"run_postprocessing": _error(exc)}