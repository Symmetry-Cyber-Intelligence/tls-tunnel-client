"""Configuration management for TLS tunnel client."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Try to load .env file if python-dotenv is available
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass  # python-dotenv is optional


@dataclass
class TunnelConfig:
    """Configuration for TLS tunnel connection."""

    # Server settings
    server_host: str
    server_port: int

    # Certificate paths
    server_cert_path: Path  # Server certificate for TLS (certificate pinning)
    client_cert_path: Path  # Client certificate + key for mTLS

    # Optional settings
    timeout: float

    @classmethod
    def from_env(cls) -> "TunnelConfig":
        """Load configuration from environment variables.

        Environment Variables:
            TUNNEL_SERVER_HOST: Server hostname (default: gb.secure2.tunnel.symmetryblack.com)
            TUNNEL_SERVER_PORT: Server port (default: 443)
            TUNNEL_SERVER_CERT: Path to server certificate for TLS (default: ~/Library/symblack/certs/tunnel.crt)
            TUNNEL_CLIENT_CERT: Path to client cert+key PEM for mTLS (default: ~/Library/symblack/certs/client.pem)
            TUNNEL_TIMEOUT: Connection timeout in seconds (default: 30)
        """
        return cls(
            server_host=os.getenv(
                "TUNNEL_SERVER_HOST", "gb.secure2.tunnel.symmetryblack.com"
            ),
            server_port=int(os.getenv("TUNNEL_SERVER_PORT", "443")),
            server_cert_path=Path(
                os.path.expanduser(
                    os.getenv(
                        "TUNNEL_SERVER_CERT", "~/Library/symblack/certs/tunnel.crt"
                    )
                )
            ),
            client_cert_path=Path(
                os.path.expanduser(
                    os.getenv(
                        "TUNNEL_CLIENT_CERT", "~/Library/symblack/certs/client.pem"
                    )
                )
            ),
            timeout=float(os.getenv("TUNNEL_TIMEOUT", "30")),
        )

    def override(
        self,
        server_host: Optional[str] = None,
        server_port: Optional[int] = None,
        server_cert_path: Optional[str] = None,
        client_cert_path: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> "TunnelConfig":
        """Create a new config with overridden values (for CLI arguments)."""
        return TunnelConfig(
            server_host=server_host or self.server_host,
            server_port=server_port or self.server_port,
            server_cert_path=Path(os.path.expanduser(server_cert_path))
            if server_cert_path
            else self.server_cert_path,
            client_cert_path=Path(os.path.expanduser(client_cert_path))
            if client_cert_path
            else self.client_cert_path,
            timeout=timeout if timeout is not None else self.timeout,
        )
