"""Custom exceptions for TLS tunnel client with descriptive error messages."""


class TLSTunnelError(Exception):
    """Base exception for TLS tunnel errors."""

    pass


class CertificateNotFoundError(TLSTunnelError):
    """Raised when a certificate file cannot be found."""

    def __init__(self, cert_type: str, path: str, env_var: str):
        self.cert_type = cert_type
        self.path = path
        self.env_var = env_var
        super().__init__(
            f"{cert_type} certificate not found at '{path}'.\n"
            f"Please verify the file exists and the path is correct.\n"
            f"You can set the path via the {env_var} environment variable."
        )


class CertificateInvalidError(TLSTunnelError):
    """Raised when a certificate file is invalid or corrupted."""

    def __init__(self, cert_type: str, path: str, reason: str):
        self.cert_type = cert_type
        self.path = path
        self.reason = reason
        super().__init__(
            f"{cert_type} certificate at '{path}' is invalid: {reason}.\n"
            f"Ensure the file contains a valid PEM-encoded certificate."
        )


class CertificateExpiredError(TLSTunnelError):
    """Raised when a certificate has expired."""

    def __init__(self, cert_type: str, path: str, expiry_date: str):
        self.cert_type = cert_type
        self.path = path
        self.expiry_date = expiry_date
        super().__init__(
            f"{cert_type} certificate at '{path}' has expired on {expiry_date}.\n"
            f"Please obtain a new certificate from your administrator."
        )


class PrivateKeyError(TLSTunnelError):
    """Raised when there's an issue with the private key."""

    def __init__(self, path: str, reason: str):
        self.path = path
        self.reason = reason
        super().__init__(
            f"Private key issue in '{path}': {reason}.\n"
            f"Ensure the file contains a valid PEM-encoded private key."
        )


class TunnelConnectionError(TLSTunnelError):
    """Raised when connection to the server fails."""

    def __init__(self, host: str, port: int, reason: str):
        self.host = host
        self.port = port
        self.reason = reason
        super().__init__(
            f"Failed to connect to {host}:{port}: {reason}.\n"
            f"Check your network connection and verify the server is accessible."
        )


class TLSHandshakeError(TLSTunnelError):
    """Raised when TLS handshake fails."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(
            f"TLS handshake failed: {reason}.\n"
            f"This may indicate certificate verification failure or protocol mismatch."
        )
