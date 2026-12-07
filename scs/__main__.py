"""Command-line entry point: ``python -m scs keygen|rotate|server|client`` (Karim, task K6).

Inside the client: /register /login /certlogin /msg <user> <text> /users /rekey /history /quit
"""

from __future__ import annotations

import argparse

from scs.config import DEFAULT_HOST, DEFAULT_PORT


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser with the keygen, rotate, server and client subcommands."""
    parser = argparse.ArgumentParser(prog="scs", description="Secure Communication Suite")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create a key pair (asks for a password)")
    keygen.add_argument("--name", required=True)

    rotate = sub.add_parser("rotate", help="rotate a key pair")
    rotate.add_argument("--name", required=True)

    server = sub.add_parser("server", help="run the chat server")
    server.add_argument("--host", default=DEFAULT_HOST)
    server.add_argument("--port", type=int, default=DEFAULT_PORT)
    server.add_argument("--verbose", action="store_true")

    client = sub.add_parser("client", help="run the chat client")
    client.add_argument("--host", default=DEFAULT_HOST)
    client.add_argument("--port", type=int, default=DEFAULT_PORT)
    client.add_argument("--verbose", action="store_true")
    client.add_argument("--tamper", action="store_true")

    return parser


def cmd_keygen(args: argparse.Namespace) -> int:
    """Create a password-protected key pair in data/keys."""
    raise NotImplementedError


def cmd_rotate(args: argparse.Namespace) -> int:
    """Rotate a key pair, archiving the old one."""
    raise NotImplementedError


def cmd_server(args: argparse.Namespace) -> int:
    """Start the chat server."""
    raise NotImplementedError


def cmd_client(args: argparse.Namespace) -> int:
    """Start the interactive chat client loop."""
    raise NotImplementedError


COMMANDS = {
    "keygen": cmd_keygen,
    "rotate": cmd_rotate,
    "server": cmd_server,
    "client": cmd_client,
}


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and dispatch to the subcommand handler."""
    args = build_parser().parse_args(argv)
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
