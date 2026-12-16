"""CLI entrypoint for afw-sidecar (unix socket only, mode 0600)."""

from __future__ import annotations

import argparse
import os
import socket
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from afw_sidecar.model import (
    DEFAULT_MODEL_ID,
    DEFAULT_WINDOW_OVERLAP,
    DEFAULT_WINDOW_SIZE,
    TransformersScorer,
)
from afw_sidecar.server import create_app


def default_socket_path(env: dict[str, str] | None = None) -> Path:
    """Resolve the unix socket path matching Go's internal/paths.RuntimeDir (ARCHITECTURE section 3)."""
    environ = os.environ if env is None else env
    afw_home = environ.get("AFW_HOME", "")
    if afw_home:
        return Path(afw_home) / "run" / "sidecar.sock"

    xdg_runtime = environ.get("XDG_RUNTIME_DIR", "")
    if xdg_runtime and os.path.isabs(xdg_runtime):
        return Path(xdg_runtime) / "afw" / "sidecar.sock"

    xdg_state = environ.get("XDG_STATE_HOME", "")
    if xdg_state and os.path.isabs(xdg_state):
        return Path(xdg_state) / "afw" / "sidecar.sock"

    return Path.home() / ".local" / "state" / "afw" / "sidecar.sock"


def ensure_private_dir(path: Path) -> None:
    """Create directory (and parents) and force mode 0700 on the final element."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def bind_unix_socket(socket_path: Path) -> socket.socket:
    """Create and bind a mode-0600 AF_UNIX listening socket without a permission race."""
    ensure_private_dir(socket_path.parent)

    try:
        st = os.lstat(socket_path)
    except FileNotFoundError:
        st = None

    if st is not None:
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(
                f"refusing to overwrite non-socket file at {socket_path}"
            )
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.5)
            probe.connect(str(socket_path))
        except (ConnectionRefusedError, FileNotFoundError):
            # Stale socket left by a crashed process: safe to remove.
            socket_path.unlink(missing_ok=True)
        except OSError as exc:
            raise RuntimeError(
                f"cannot probe existing socket {socket_path}: {exc}"
            ) from exc
        else:
            raise RuntimeError(
                f"another afw-sidecar is already listening on {socket_path}"
            )
        finally:
            probe.close()

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        sock.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        sock.listen(128)
    except BaseException:
        sock.close()
        raise
    finally:
        os.umask(old_umask)
    return sock


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser (no TCP flags, unix socket only)."""
    parser = argparse.ArgumentParser(
        prog="afw-sidecar",
        description="Optional prompt-injection scoring sidecar for afw.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser(
        "serve",
        help="Start the scoring service on a mode-0600 unix socket.",
    )
    serve.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Unix socket path (default: XDG runtime/state afw/sidecar.sock).",
    )
    serve.add_argument(
        "--model",
        default=os.environ.get("AFW_SIDECAR_MODEL", DEFAULT_MODEL_ID),
        help=f"Hugging Face model ID (default: {DEFAULT_MODEL_ID}).",
    )
    serve.add_argument(
        "--device",
        default="cpu",
        help="PyTorch device (default: cpu).",
    )
    serve.add_argument(
        "--window-size",
        type=int,
        default=DEFAULT_WINDOW_SIZE,
        help=f"Token window size (default: {DEFAULT_WINDOW_SIZE}).",
    )
    serve.add_argument(
        "--overlap",
        type=int,
        default=DEFAULT_WINDOW_OVERLAP,
        help=f"Overlap tokens between consecutive windows (default: {DEFAULT_WINDOW_OVERLAP}).",
    )
    serve.add_argument(
        "--offline",
        action="store_true",
        help="Load model from local Hugging Face cache only.",
    )
    return parser


def run_serve(args: argparse.Namespace) -> int:
    """Load the model, bind the unix socket, and serve requests."""
    import uvicorn

    socket_path = args.socket if args.socket is not None else default_socket_path()
    scorer = TransformersScorer(
        model_id=args.model,
        device=args.device,
        window_size=args.window_size,
        overlap=args.overlap,
        local_files_only=True if args.offline else None,
    )
    app = create_app(scorer)
    sock = bind_unix_socket(socket_path)
    try:
        print(
            f"afw-sidecar: listening on {socket_path} (model={scorer.model_id})",
            file=sys.stderr,
            flush=True,
        )
        config = uvicorn.Config(
            app,
            fd=sock.fileno(),
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(config)
        server.run()
    finally:
        sock.close()
        try:
            st = os.lstat(socket_path)
            if stat.S_ISSOCK(st.st_mode):
                socket_path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for the afw-sidecar console script."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        return run_serve(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
