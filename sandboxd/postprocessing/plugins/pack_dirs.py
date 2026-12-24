import logging
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

from ..paths import DUMPS_DIR, DUMPS_ZIP, EXTRACTED_DIR, EXTRACTED_ZIP
from .plugin_base import PostprocessContext

logger = logging.getLogger(__name__)


def _fits(files: List[Path], limit: int) -> Tuple[List[Path], List[Path]]:
    """(What goes into the archive, what does not), in the order given."""
    packed, left, total = [], [], 0
    for path in files:
        size = path.stat().st_size
        if total + size > limit:
            left.append(path)
            continue
        total += size
        packed.append(path)
    return packed, left


def _files(source: Path) -> List[Path]:
    return sorted(p for p in source.rglob("*") if p.is_file())


def archive_limits(context: PostprocessContext) -> Dict[str, Tuple[str, int]]:
    """directory -> its archive and how many bytes go into it."""
    return {EXTRACTED_DIR: (EXTRACTED_ZIP, context.config.extracted.max_total_extracted_size),
            DUMPS_DIR: (DUMPS_ZIP, context.config.memdump.max_total_packed_size)}


def left_out(context: PostprocessContext) -> Dict[str, List[Path]]:
    """directory -> the files that will not fit its archive. For the report,
    which is written before the archives are (`cape_analysis`): nothing
    writes to the two directories in between."""
    return {directory: _fits(_files(context.analysis_dir / directory), limit)[1]
            for directory, (_, limit) in archive_limits(context).items()}


def _pack(analysis_dir: Path, directory: str, archive: str, limit: int) -> None:
    """Pack `directory` into `archive` beside it and remove what was packed.

    The shape compress_ipt gives ipt.zip: members carry the directory's own
    layout (`extracted/<file>`), which is the name each file uploaded under
    before 2026-11-13, when these two directories went to the platform a
    file at a time -- 481 memory dumps and 266 extracted files for one
    120 s Steam installer, against a manifest of 1024 names.

    **Everything in the directory is packed, sidecars included.** The
    directory is the ground truth: which file is whose is in
    cape_results.json (`dropped`, `procmemory`), written by cape_analysis
    before this runs, from these same files -- so this must stay after it in
    POSTPROCESS_PLUGINS.

    `limit` bounds the members' total size, because the platform's download
    path refuses an entry over 4 GiB minus 16 bytes (packaging.py,
    _MAX_ENTRY). What does not fit is left in the directory, the first files
    in name order having been packed. `stages._collect` uploads it a file at a
    time, after everything else and as far as the job has room; where it has
    none the job's directory stays on Dom0, and the report says which files
    those are (`left_out`). Until 2026-12-24 they were neither uploaded nor
    kept, and the page said they were in the archive.

    An empty directory makes no archive -- `stages._trace` creates both
    directories for every job, and an empty zip in every manifest would say
    something was recovered when nothing was.
    """
    source = analysis_dir / directory
    target = analysis_dir / archive
    files = _files(source)
    if not files:
        logger.info("%s is empty; no %s", directory, archive)
        return

    packed, left = _fits(files, limit)
    # The files go only once the zip is whole, and a zip that is not whole
    # goes too: `stages._collect` takes what is beside an archive for what
    # did not fit it, and uploads it last.
    try:
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zipf:
            for path in packed:
                zipf.write(path, path.relative_to(analysis_dir).as_posix())
    except BaseException:
        target.unlink(missing_ok=True)
        raise

    for path in packed:
        path.unlink()
    if left:
        logger.warning(
            "%s: %d of %d files did not fit under %d bytes and are not in %s",
            directory, len(left), len(files), limit, archive,
        )
        return
    # Deepest first; the directory itself last.
    for sub in sorted((p for p in source.rglob("*") if p.is_dir()), reverse=True):
        sub.rmdir()
    source.rmdir()


def compress_extracted(context: PostprocessContext) -> None:
    """fileextractor's `-D` directory, as extracted.zip."""
    _pack(context.analysis_dir, EXTRACTED_DIR, *archive_limits(context)[EXTRACTED_DIR])


def compress_dumps(context: PostprocessContext) -> None:
    """memdump's `--memdump-dir`, as dumps.zip."""
    _pack(context.analysis_dir, DUMPS_DIR, *archive_limits(context)[DUMPS_DIR])
