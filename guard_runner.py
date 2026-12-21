"""Runtime policy gate for generated scripts.

This is a lightweight Python-level guard, not an operating-system sandbox.
It restricts standard Python socket and file-opening APIs while the generated
script runs.
"""

from __future__ import annotations

import builtins
import io
import ipaddress
import os
import runpy
import socket
import sys
from pathlib import Path
from typing import Any


WORKSPACE_DIR = Path(__file__).resolve().parent
PROTECTED_FILES = {
    "main.py",
    "guard_runner.py",
    "pyproject.toml",
    ".replit",
    "audit_ledger.jsonl",
    "audit_ledger.head",
}
_ORIGINAL_BUILTINS_OPEN = builtins.open
_ORIGINAL_IO_OPEN = io.open
_ORIGINAL_OS_OPEN = os.open
_ORIGINAL_GETADDRINFO = socket.getaddrinfo
_ORIGINAL_GETHOSTBYNAME = socket.gethostbyname
_ORIGINAL_GETHOSTBYNAME_EX = socket.gethostbyname_ex
_ORIGINAL_CREATE_CONNECTION = socket.create_connection
_ORIGINAL_SOCKET_CONNECT = socket.socket.connect
_ORIGINAL_SOCKET_CONNECT_EX = socket.socket.connect_ex
_ORIGINAL_SOCKET_SENDTO = socket.socket.sendto
_ORIGINAL_SOCKET_SENDMSG = getattr(socket.socket, "sendmsg", None)


def _normalize_domain(value: str) -> str | None:
    value = value.strip().rstrip(".").lower()
    if not value or any(character in value for character in "/:@[]"):
        return None
    try:
        domain = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(character.isalnum() or character == "-" for character in label)
            for label in labels
        )
    ):
        return None
    return domain


def _normalize_ip(value: str) -> str | None:
    try:
        return ipaddress.ip_address(value.split("%", 1)[0]).compressed
    except ValueError:
        return None


class RuntimeGuard:
    """Install and restore the process-local network and write policy hooks."""

    def __init__(
        self,
        allowed_domains: set[str] | frozenset[str],
        workspace_dir: str | os.PathLike[str] = WORKSPACE_DIR,
    ) -> None:
        self.workspace_dir = Path(workspace_dir).resolve()
        self.allowed_domains = frozenset(
            domain
            for value in allowed_domains
            if (domain := _normalize_domain(value)) is not None
        )
        self.allowed_ips: set[str] = set()
        self._restore_callbacks: list[tuple[Any, str, Any]] = []

        self.protected_paths = {
            (self.workspace_dir / filename).resolve()
            for filename in PROTECTED_FILES
        }

    def _blocked_network(self, host: object) -> PermissionError:
        return PermissionError(f"BLOCKED_NETWORK_EGRESS: {host}")

    def _check_network_host(self, host: object) -> None:
        if host is None:
            # getaddrinfo(None, ..., AI_PASSIVE) is used for local listeners.
            return
        if isinstance(host, bytes):
            try:
                host = host.decode("ascii")
            except UnicodeDecodeError:
                raise self._blocked_network(host) from None
        host_text = str(host).strip()
        ip_address = _normalize_ip(host_text)
        if ip_address:
            if ip_address not in self.allowed_ips:
                raise self._blocked_network(host_text)
            return
        domain = _normalize_domain(host_text)
        if domain not in self.allowed_domains:
            raise self._blocked_network(host_text)

    def guarded_getaddrinfo(self, host: Any, *args: Any, **kwargs: Any) -> Any:
        self._check_network_host(host)
        result = _ORIGINAL_GETADDRINFO(host, *args, **kwargs)
        if host is not None:
            for entry in result:
                try:
                    address = _normalize_ip(str(entry[4][0]))
                except (IndexError, TypeError):
                    address = None
                if address:
                    self.allowed_ips.add(address)
        return result

    def guarded_gethostbyname(self, host: str) -> str:
        self._check_network_host(host)
        result = _ORIGINAL_GETHOSTBYNAME(host)
        address = _normalize_ip(result)
        if address:
            self.allowed_ips.add(address)
        return result

    def guarded_gethostbyname_ex(self, host: str) -> tuple[str, list[str], list[str]]:
        self._check_network_host(host)
        result = _ORIGINAL_GETHOSTBYNAME_EX(host)
        for value in result[2]:
            address = _normalize_ip(value)
            if address:
                self.allowed_ips.add(address)
        return result

    def guarded_create_connection(self, address: Any, *args: Any, **kwargs: Any) -> Any:
        host = address[0] if isinstance(address, tuple) and address else address
        self._check_network_host(host)
        return _ORIGINAL_CREATE_CONNECTION(address, *args, **kwargs)

    def _check_connect_address(self, family: int, address: Any) -> None:
        if family not in (socket.AF_INET, socket.AF_INET6):
            return
        host = address[0] if isinstance(address, tuple) and address else address
        self._check_network_host(host)

    def _resolve_write_target(self, file: Any, dir_fd: int | None = None) -> Path:
        if isinstance(file, int):
            descriptor_path = Path(f"/proc/self/fd/{file}")
            try:
                raw_path = os.readlink(descriptor_path)
            except OSError:
                raise PermissionError(
                    f"BLOCKED_FILE_WRITE: descriptor {file}"
                ) from None
            if raw_path.endswith(" (deleted)"):
                raw_path = raw_path[:-10]
            target = Path(raw_path)
        else:
            raw_path = os.fsdecode(os.fspath(file))
            candidate = Path(raw_path)
            if dir_fd is not None and not candidate.is_absolute():
                try:
                    directory = Path(os.readlink(f"/proc/self/fd/{dir_fd}"))
                except OSError:
                    raise PermissionError(
                        f"BLOCKED_FILE_WRITE: {raw_path}"
                    ) from None
                candidate = directory / candidate
            elif not candidate.is_absolute():
                candidate = self.workspace_dir / candidate
            target = candidate

        try:
            resolved = target.resolve(strict=False)
        except (OSError, RuntimeError):
            raise PermissionError(f"BLOCKED_FILE_WRITE: {target}") from None
        try:
            if os.path.commonpath((str(self.workspace_dir), str(resolved))) != str(
                self.workspace_dir
            ):
                raise PermissionError(f"BLOCKED_FILE_WRITE: {target}")
        except ValueError:
            raise PermissionError(f"BLOCKED_FILE_WRITE: {target}") from None

        if resolved in self.protected_paths:
            raise PermissionError(f"BLOCKED_FILE_WRITE: {target}")
        return resolved

    def guarded_builtin_open(self, file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if any(flag in mode for flag in ("w", "a", "x", "+")):
            self._resolve_write_target(file)
        return _ORIGINAL_BUILTINS_OPEN(file, mode, *args, **kwargs)

    def guarded_io_open(self, file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if any(flag in mode for flag in ("w", "a", "x", "+")):
            self._resolve_write_target(file)
        return _ORIGINAL_IO_OPEN(file, mode, *args, **kwargs)

    def guarded_os_open(
        self, path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        write_flags = (
            os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        )
        if flags & write_flags:
            self._resolve_write_target(path, dir_fd=dir_fd)
        return _ORIGINAL_OS_OPEN(path, flags, mode, dir_fd=dir_fd)

    def _patch(self, owner: Any, name: str, replacement: Any) -> None:
        original = getattr(owner, name)
        self._restore_callbacks.append((owner, name, original))
        setattr(owner, name, replacement)

    def install(self) -> None:
        self._patch(socket, "getaddrinfo", self.guarded_getaddrinfo)
        self._patch(socket, "gethostbyname", self.guarded_gethostbyname)
        self._patch(socket, "gethostbyname_ex", self.guarded_gethostbyname_ex)
        self._patch(socket, "create_connection", self.guarded_create_connection)

        def guarded_connect(sock: socket.socket, address: Any) -> Any:
            self._check_connect_address(sock.family, address)
            return _ORIGINAL_SOCKET_CONNECT(sock, address)

        def guarded_connect_ex(sock: socket.socket, address: Any) -> Any:
            self._check_connect_address(sock.family, address)
            return _ORIGINAL_SOCKET_CONNECT_EX(sock, address)

        def guarded_sendto(sock: socket.socket, data: Any, *args: Any) -> int:
            address = args[-1] if args else None
            if address is not None:
                self._check_connect_address(sock.family, address)
            return _ORIGINAL_SOCKET_SENDTO(sock, data, *args)

        self._patch(socket.socket, "connect", guarded_connect)
        self._patch(socket.socket, "connect_ex", guarded_connect_ex)
        self._patch(socket.socket, "sendto", guarded_sendto)
        if _ORIGINAL_SOCKET_SENDMSG is not None:
            def guarded_sendmsg(
                sock: socket.socket,
                buffers: Any,
                ancdata: Any = (),
                flags: int = 0,
                address: Any = None,
            ) -> int:
                if address is not None:
                    self._check_connect_address(sock.family, address)
                return _ORIGINAL_SOCKET_SENDMSG(
                    sock, buffers, ancdata, flags, address
                )

            self._patch(socket.socket, "sendmsg", guarded_sendmsg)
        self._patch(builtins, "open", self.guarded_builtin_open)
        self._patch(io, "open", self.guarded_io_open)
        self._patch(os, "open", self.guarded_os_open)

    def restore(self) -> None:
        while self._restore_callbacks:
            owner, name, original = self._restore_callbacks.pop()
            setattr(owner, name, original)


def _parse_allowed_domains(value: str) -> set[str]:
    return {
        domain
        for item in value.split(",")
        if (domain := _normalize_domain(item)) is not None
    }


def run_script(script_path: str, allowed_domains: set[str]) -> int:
    script = Path(script_path)
    if not script.is_absolute():
        script = WORKSPACE_DIR / script
    try:
        resolved_script = script.resolve(strict=True)
        resolved_script.relative_to(WORKSPACE_DIR)
    except (OSError, RuntimeError, ValueError):
        print(
            "Refusing to run a script outside the workspace or a missing script.",
            file=sys.stderr,
        )
        return 2
    if (
        not resolved_script.is_file()
        or resolved_script.suffix.lower() != ".py"
        or resolved_script in {
            (WORKSPACE_DIR / filename).resolve()
            for filename in PROTECTED_FILES
        }
    ):
        print("Refusing to run a protected or non-Python file.", file=sys.stderr)
        return 2

    guard = RuntimeGuard(allowed_domains)
    original_argv = sys.argv
    try:
        guard.install()
        sys.argv = [str(resolved_script), *original_argv[2:]]
        runpy.run_path(str(resolved_script), run_name="__main__")
    except PermissionError as error:
        message = str(error)
        if message.startswith(
            ("BLOCKED_NETWORK_EGRESS:", "BLOCKED_FILE_WRITE:")
        ):
            print(message, file=sys.stderr)
            return 77
        raise
    finally:
        sys.argv = original_argv
        guard.restore()
    return 0


def main() -> int:
    script = sys.argv[1] if len(sys.argv) > 1 else "workspace_script.py"
    allowed_domains = _parse_allowed_domains(os.environ.get("ALLOWED_DOMAINS", ""))
    return run_script(script, allowed_domains)


if __name__ == "__main__":
    raise SystemExit(main())
