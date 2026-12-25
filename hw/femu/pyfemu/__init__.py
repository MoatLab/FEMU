# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared Python helpers for FEMU scripts and tools.

Zero external dependencies: relies solely on the Python 3 standard library.
"""

from .qmp import (
    QmpClient,
    QmpConnectError,
    QmpError,
    find_femu_devices,
    run_qmp_stdio,
)
from .config import (
    compile_model_args,
    compile_qemu_args,
    load_profile,
    profile_digest,
    verify_qemu_realize,
)

__all__ = [
    "QmpClient",
    "QmpConnectError",
    "QmpError",
    "find_femu_devices",
    "run_qmp_stdio",
    "compile_model_args",
    "compile_qemu_args",
    "load_profile",
    "profile_digest",
    "verify_qemu_realize",
]
