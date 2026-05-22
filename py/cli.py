#!/usr/bin/env python3
"""Command-line interface for TLS tunnel client."""

import argparse
import logging
import sys

from .config import TunnelConfig
from .exceptions import TLSTunnelError
from .tls_tunnel_client import TLSTunnelClient


def setup_logging(verbose: bool) -> None:
    """Configure logging based on verbosity."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main() -> int:
    """Main entry point for CLI."""
    parser = argparse.ArgumentParser(
        description="TLS Tunnel Client - Connect to a secure tunnel server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Environment Variables:
  TUNNEL_SERVER_HOST    Server hostname (default: gb.secure2.tunnel.symmetryblack.com)
  TUNNEL_SERVER_PORT    Server port (default: 443)
  TUNNEL_SERVER_CERT    Path to server certificate for TLS (tunnel.crt)
  TUNNEL_CLIENT_CERT    Path to client certificate+key for mTLS (client.pem)
  TUNNEL_TIMEOUT        Connection timeout in seconds (default: 30)

Examples:
  # Verify connection with default settings
  python -m py --verify

  # Connect with custom certificate paths
  python -m py --server-cert /path/to/tunnel.crt --client-cert /path/to/client.pem --verify

  # Use environment variables
  export TUNNEL_SERVER_CERT=/path/to/tunnel.crt
  export TUNNEL_CLIENT_CERT=/path/to/client.pem
  python -m py --verify
        """,
    )

    parser.add_argument(
        "--verify",
        "-V",
        action="store_true",
        help="Verify the connection and display connection info",
    )

    parser.add_argument(
        "--server",
        "-s",
        type=str,
        metavar="HOST",
        help="Server hostname (overrides TUNNEL_SERVER_HOST)",
    )

    parser.add_argument(
        "--port",
        "-p",
        type=int,
        metavar="PORT",
        help="Server port (overrides TUNNEL_SERVER_PORT)",
    )

    parser.add_argument(
        "--server-cert",
        type=str,
        metavar="PATH",
        help="Path to server certificate for TLS (overrides TUNNEL_SERVER_CERT)",
    )

    parser.add_argument(
        "--client-cert",
        type=str,
        metavar="PATH",
        help="Path to client certificate+key PEM for mTLS (overrides TUNNEL_CLIENT_CERT)",
    )

    parser.add_argument(
        "--timeout",
        "-t",
        type=float,
        metavar="SECONDS",
        help="Connection timeout (overrides TUNNEL_TIMEOUT)",
    )

    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Enable verbose/debug output"
    )

    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Only validate certificates without connecting",
    )

    args = parser.parse_args()

    setup_logging(args.verbose)

    # Load config and apply CLI overrides
    config = TunnelConfig.from_env()
    config = config.override(
        server_host=args.server,
        server_port=args.port,
        server_cert_path=args.server_cert,
        client_cert_path=args.client_cert,
        timeout=args.timeout,
    )

    try:
        client = TLSTunnelClient(config)

        if args.validate_only:
            print("Validating certificates...")
            client.validate_certificates()
            print("All certificates are valid!")
            return 0

        if args.verify:
            print(f"Connecting to {config.server_host}:{config.server_port}...")
            success, message = client.verify_connection()
            print(message)
            return 0 if success else 1

        # Default: just verify connection
        print(f"Connecting to {config.server_host}:{config.server_port}...")
        success, message = client.verify_connection()
        print(message)
        return 0 if success else 1

    except TLSTunnelError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted by user")
        return 130


if __name__ == "__main__":
    sys.exit(main())
