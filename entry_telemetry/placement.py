"""Optional layout consistency check. A marker alone does not identify code."""
from pathlib import Path

from telemetry.decode import require


def arguments(parser):
    parser.add_argument("--kernel", type=Path, dest="kernel_path",
                        help="compare x25 with an independently pinned diagnostic kernel")
    parser.add_argument("--kernel-sha256")
    parser.add_argument("--expected-kernel-pa", type=lambda n: int(n, 0),
                        help="additional independent PA to compare against the implied kernel base")


def derive(tables, review, expected_kernel_pa=None):
    """Use only with a result from kernel.admit(). No live or historical map inference."""
    from board_entry_memory import check as memory
    info, log, cfg = (review[k] for k in ("memory", "logger", "layout"))
    delta = log["offsets"]["_bootstrap_pagetables"]
    require(type(tables) is int and tables > delta and tables % memory.PAGE == 0,
            "x25 is outside the linked layout")
    kernel = tables - delta
    window = kernel - memory.PREFIX
    require(0 < window and window % memory.BLOCK == 0
            and kernel + memory.WINDOW < memory.LIMIT, "x25 implies invalid kernel alignment or range")
    args = kernel + cfg["boot_args_offset"]
    require(tables + memory.BOOT_TABLES <= args and args % memory.ALIGN == 0
            and args + memory.ALIGN == kernel + cfg["top_offset"] <= window + memory.WINDOW,
            "implied table, arguments or allocation outside the bootstrap mapping")
    if expected_kernel_pa is not None:
        require(type(expected_kernel_pa) is int and kernel == expected_kernel_pa,
                "inconsistent independent kernel PA")
    return dict(kernel_sha256=info["sha256"], logger_sha256=log["code_sha256"],
                inferred_kernel_pa=hex(kernel), inferred_entry_pa=hex(kernel+info["offsets"]["__start"]),
                inferred_logger_pa=hex(kernel+log["offsets"]["_opd_bootstrap_log"]),
                inferred_args_pa=hex(args), inferred_window_pa=hex(window),
                bootstrap_pages_required=memory.bootstrap_pages(window),
                compared_to_independent_pa=expected_kernel_pa is not None,
                image_identity_proven=False, allocation_observed=False, table_bytes_observed=False,
                scope="Layout consistency with a supplied binary. No memory map, code or table bytes observed.")


def compare(result, *, kernel_path=None, kernel_sha256=None, expected_kernel_pa=None):
    if kernel_path is kernel_sha256 is expected_kernel_pa is None:
        return result
    require(kernel_path is not None and isinstance(kernel_sha256, str),
            "supply both --kernel and --kernel-sha256")
    # Lazy import so the ordinary wire parser remains independent of the TCG harness.
    from entry_telemetry.kernel import admit
    _, review = admit(Path(kernel_path), kernel_sha256.lower())
    record = result.get("entry_appearance", result)
    tables = record["entry"]["bootstrap_pagetables"]
    return result | dict(linked_layout=derive(tables, review, expected_kernel_pa))
