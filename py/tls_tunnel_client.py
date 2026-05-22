"""TLS Tunnel Client implementation using Python's ssl module."""

import logging
import socket
import ssl
from pathlib import Path
from typing import Optional, Tuple

from .config import TunnelConfig
from .exceptions import (
    CertificateInvalidError,
    CertificateNotFoundError,
    PrivateKeyError,
    TLSHandshakeError,
    TunnelConnectionError,
)

logger = logging.getLogger(__name__)


class TLSTunnelClient:
    """Client for establishing TLS connections to a tunnel server."""

    def __init__(self, config: Optional[TunnelConfig] = None):
        """Initialize the TLS tunnel client.

        Args:
            config: Optional TunnelConfig. If not provided, loads from environment.
        """
        self.config = config or TunnelConfig.from_env()
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._socket: Optional[ssl.SSLSocket] = None
        self._pinned_cert_der: Optional[bytes] = None

    def validate_certificates(self) -> None:
        """Validate that all certificate files exist and are readable.

        Raises:
            CertificateNotFoundError: If a certificate file doesn't exist.
            CertificateInvalidError: If a certificate is malformed.
            PrivateKeyError: If the private key is invalid.
        """
        self._validate_server_certificate()
        self._validate_client_certificate()

    def _load_pinned_certificate(self) -> bytes:
        """Load and parse the pinned server certificate, returning DER bytes."""
        path = self.config.server_cert_path

        with open(path, "rb") as f:
            pem_data = f.read()

        # Convert PEM to DER for comparison
        # Use ssl to do the conversion by loading into a context and extracting
        import base64

        # Extract the base64 content between BEGIN and END markers
        pem_str = pem_data.decode("utf-8")
        lines = pem_str.strip().split("\n")

        # Find certificate content (may have multiple certs, use first one)
        cert_lines = []
        in_cert = False
        for line in lines:
            if "-----BEGIN CERTIFICATE-----" in line:
                in_cert = True
                continue
            elif "-----END CERTIFICATE-----" in line:
                break
            elif in_cert:
                cert_lines.append(line.strip())

        if not cert_lines:
            raise CertificateInvalidError(
                "Server",
                str(path),
                "could not extract certificate data from PEM file",
            )

        cert_b64 = "".join(cert_lines)
        return base64.b64decode(cert_b64)

    def _validate_server_certificate(self) -> None:
        """Validate the server certificate (used for certificate pinning)."""
        path = self.config.server_cert_path

        if not path.exists():
            raise CertificateNotFoundError("Server", str(path), "TUNNEL_SERVER_CERT")

        if not path.is_file():
            raise CertificateInvalidError("Server", str(path), "path is not a file")

        # Try to read and parse the certificate
        try:
            with open(path, "rb") as f:
                cert_data = f.read()

            if b"-----BEGIN CERTIFICATE-----" not in cert_data:
                raise CertificateInvalidError(
                    "Server",
                    str(path),
                    "file does not contain a PEM-encoded certificate. "
                    "Expected to find '-----BEGIN CERTIFICATE-----' header",
                )

            # Load and cache the pinned certificate in DER format
            self._pinned_cert_der = self._load_pinned_certificate()

            logger.debug(f"Server certificate validated: {path}")

        except CertificateInvalidError:
            raise
        except PermissionError:
            raise CertificateInvalidError(
                "Server", str(path), "permission denied - cannot read file"
            )
        except Exception as e:
            raise CertificateInvalidError("Server", str(path), str(e))

    def _validate_client_certificate(self) -> None:
        """Validate the client certificate and private key."""
        path = self.config.client_cert_path

        if not path.exists():
            raise CertificateNotFoundError("Client", str(path), "TUNNEL_CLIENT_CERT")

        if not path.is_file():
            raise CertificateInvalidError("Client", str(path), "path is not a file")

        try:
            with open(path, "rb") as f:
                pem_data = f.read()

            has_cert = b"-----BEGIN CERTIFICATE-----" in pem_data
            has_key = (
                b"-----BEGIN PRIVATE KEY-----" in pem_data
                or b"-----BEGIN RSA PRIVATE KEY-----" in pem_data
                or b"-----BEGIN EC PRIVATE KEY-----" in pem_data
            )

            if not has_cert:
                raise CertificateInvalidError(
                    "Client",
                    str(path),
                    "file does not contain a PEM-encoded certificate. "
                    "Expected to find '-----BEGIN CERTIFICATE-----' header",
                )

            if not has_key:
                raise PrivateKeyError(
                    str(path),
                    "file does not contain a PEM-encoded private key. "
                    "The client.pem file should contain both the certificate and private key. "
                    "Expected to find '-----BEGIN PRIVATE KEY-----' or similar header",
                )

            # Validate by attempting to load into SSL context
            test_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            test_ctx.check_hostname = False
            test_ctx.verify_mode = ssl.CERT_NONE
            test_ctx.load_cert_chain(certfile=str(path))

            logger.debug(f"Client certificate validated: {path}")

        except ssl.SSLError as e:
            error_msg = str(e).lower()
            if "key" in error_msg:
                raise PrivateKeyError(str(path), str(e))
            raise CertificateInvalidError("Client", str(path), str(e))
        except PermissionError:
            raise CertificateInvalidError(
                "Client", str(path), "permission denied - cannot read file"
            )
        except (CertificateInvalidError, PrivateKeyError):
            raise
        except Exception as e:
            raise CertificateInvalidError("Client", str(path), str(e))

    def _create_ssl_context(self) -> ssl.SSLContext:
        """Create and configure the SSL context.

        Uses certificate pinning - after TLS handshake, we verify the server
        presents the exact certificate specified in tunnel.crt.
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        # Set minimum TLS version for security
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        # Don't verify server certificate chain - we'll pin manually
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        # Load client certificate and private key for mTLS
        ctx.load_cert_chain(certfile=str(self.config.client_cert_path))

        return ctx

    def _verify_pinned_certificate(self, sock: ssl.SSLSocket) -> None:
        """Verify the server's certificate matches our pinned certificate.

        Args:
            sock: The connected SSL socket

        Raises:
            TLSHandshakeError: If certificate doesn't match
        """
        # Get the server's certificate in DER format
        server_cert_der = sock.getpeercert(binary_form=True)

        if server_cert_der is None:
            raise TLSHandshakeError(
                "Server did not present a certificate. "
                "This may indicate a protocol mismatch or server misconfiguration."
            )

        if server_cert_der != self._pinned_cert_der:
            raise TLSHandshakeError(
                "Server certificate does not match pinned certificate (tunnel.crt). "
                "The server presented a different certificate than expected. "
                "Ensure you have the correct tunnel.crt file for this server."
            )

        logger.debug("Server certificate matches pinned certificate")

    def connect(self) -> ssl.SSLSocket:
        """Establish a TLS connection to the tunnel server.

        Returns:
            The connected SSL socket.

        Raises:
            Various TLSTunnelError subclasses on failure.
        """
        # Validate certificates first
        self.validate_certificates()

        # Create SSL context
        self._ssl_context = self._create_ssl_context()

        # Create and connect socket
        try:
            raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_socket.settimeout(self.config.timeout)

            logger.info(
                f"Connecting to {self.config.server_host}:{self.config.server_port}..."
            )

            raw_socket.connect((self.config.server_host, self.config.server_port))

        except socket.gaierror as e:
            raise TunnelConnectionError(
                self.config.server_host,
                self.config.server_port,
                f"DNS resolution failed - could not resolve hostname. {e}",
            )
        except socket.timeout:
            raise TunnelConnectionError(
                self.config.server_host,
                self.config.server_port,
                f"connection timed out after {self.config.timeout} seconds",
            )
        except OSError as e:
            raise TunnelConnectionError(
                self.config.server_host, self.config.server_port, str(e)
            )

        # Wrap with TLS
        try:
            self._socket = self._ssl_context.wrap_socket(
                raw_socket, server_hostname=self.config.server_host
            )
            logger.debug("TLS handshake completed")

            # Verify the server certificate matches our pinned certificate
            self._verify_pinned_certificate(self._socket)

            logger.info("TLS connection established with pinned certificate verification")

        except TLSHandshakeError:
            if self._socket:
                self._socket.close()
            else:
                raw_socket.close()
            raise
        except ssl.SSLError as e:
            raw_socket.close()
            raise TLSHandshakeError(str(e))

        return self._socket

    def get_connection_info(self) -> dict:
        """Get information about the current connection.

        Returns:
            Dictionary with connection details.
        """
        if not self._socket:
            return {"connected": False}

        try:
            peer_cert = self._socket.getpeercert()
            cipher = self._socket.cipher()

            # Extract subject CN
            subject = {}
            if peer_cert and "subject" in peer_cert:
                for item in peer_cert["subject"]:
                    if item[0]:
                        subject[item[0][0]] = item[0][1]

            # Extract issuer
            issuer = {}
            if peer_cert and "issuer" in peer_cert:
                for item in peer_cert["issuer"]:
                    if item[0]:
                        issuer[item[0][0]] = item[0][1]

            return {
                "connected": True,
                "server": f"{self.config.server_host}:{self.config.server_port}",
                "tls_version": self._socket.version(),
                "cipher_suite": cipher[0] if cipher else None,
                "cipher_bits": cipher[2] if cipher else None,
                "peer_certificate_subject": subject,
                "peer_certificate_issuer": issuer,
                "peer_certificate_expires": peer_cert.get("notAfter") if peer_cert else None,
                "certificate_pinned": True,
            }
        except Exception as e:
            return {"connected": True, "info_error": str(e)}

    def verify_connection(self) -> Tuple[bool, str]:
        """Verify the connection is working.

        Returns:
            Tuple of (success: bool, message: str)
        """
        try:
            self.connect()
            info = self.get_connection_info()

            message = (
                f"Connection successful!\n"
                f"  Server: {info.get('server')}\n"
                f"  TLS Version: {info.get('tls_version')}\n"
                f"  Cipher: {info.get('cipher_suite')} ({info.get('cipher_bits')} bits)\n"
                f"  Server CN: {info.get('peer_certificate_subject', {}).get('commonName', 'N/A')}\n"
                f"  Certificate Expires: {info.get('peer_certificate_expires', 'N/A')}\n"
                f"  Certificate Pinned: Yes"
            )

            return True, message

        except Exception as e:
            return False, str(e)
        finally:
            self.close()

    def close(self) -> None:
        """Close the connection."""
        if self._socket:
            try:
                self._socket.close()
            except Exception:
                pass
            self._socket = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False
