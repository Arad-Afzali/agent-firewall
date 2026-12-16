"""Unit tests for afw_sidecar.cli socket path, permissions, and argument parsing."""

from __future__ import annotations

import os
import socket
import stat
import tempfile
from pathlib import Path

import pytest

from afw_sidecar.cli import bind_unix_socket, build_parser, default_socket_path


def test_default_socket_path_precedence() -> None:
    p = default_socket_path(
        {
            "AFW_HOME": "/home/user/custom",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "XDG_STATE_HOME": "/home/user/state",
        }
    )
    assert p == Path("/home/user/custom/run/sidecar.sock")

    p2 = default_socket_path(
        {
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "XDG_STATE_HOME": "/home/user/state",
        }
    )
    assert p2 == Path("/run/user/1000/afw/sidecar.sock")

    # Relative XDG_RUNTIME_DIR must be ignored per XDG spec (matches Go internal/paths).
    p3 = default_socket_path(
        {
            "XDG_RUNTIME_DIR": "relative/dir",
            "XDG_STATE_HOME": "/home/user/state",
        }
    )
    assert p3 == Path("/home/user/state/afw/sidecar.sock")

    p4 = default_socket_path({"XDG_RUNTIME_DIR": "rel", "XDG_STATE_HOME": "rel"})
    assert p4 == Path.home() / ".local" / "state" / "afw" / "sidecar.sock"


def test_bind_unix_socket_permissions_and_guards() -> None:
    # Use a short temp dir because macOS limits sun_path to 104 bytes.
    with tempfile.TemporaryDirectory(prefix="afw_") as tmp:
        sock_dir = Path(tmp) / "run"
        sock_path = sock_dir / "sidecar.sock"

        s = bind_unix_socket(sock_path)
        try:
            dir_mode = stat.S_IMODE(os.stat(sock_dir).st_mode)
            sock_mode = stat.S_IMODE(os.lstat(sock_path).st_mode)
            assert dir_mode == 0o700
            assert sock_mode == 0o600
            assert stat.S_ISSOCK(os.lstat(sock_path).st_mode)

            # Binding again while live must fail instead of clobbering.
            with pytest.raises(RuntimeError, match="already listening"):
                bind_unix_socket(sock_path)
        finally:
            s.close()

        # After closing (stale socket left behind), binding again replaces it.
        s2 = bind_unix_socket(sock_path)
        try:
            assert stat.S_IMODE(os.lstat(sock_path).st_mode) == 0o600
        finally:
            s2.close()
            sock_path.unlink(missing_ok=True)

        # Refuses to overwrite a regular file.
        reg = Path(tmp) / "not_a_socket"
        reg.write_text("hello")
        with pytest.raises(RuntimeError, match="non-socket"):
            bind_unix_socket(reg)
        assert reg.read_text() == "hello"


def test_cli_parser_no_tcp_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(["serve", "--model", "custom/model", "--offline"])
    assert args.command == "serve"
    assert args.model == "custom/model"
    assert args.offline is True

    for bad_flag in ("--host", "--port"):
        with pytest.raises(SystemExit):
            parser.parse_args(["serve", bad_flag, "1234"])
