# Python TLS Tunnel Client

A Python client for establishing secure TLS connections to the tunnel server using mutual TLS (mTLS) authentication with certificate pinning.

## Requirements

- Python 3.8 or higher
- No external dependencies required (uses Python standard library)
- Optional: `python-dotenv` for `.env` file support

## Installation

1. Navigate to the repository root:
   ```bash
   cd /path/to/tls-tunnel-client
   ```

2. (Optional) Create a virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On macOS/Linux
   ```

3. (Optional) Install optional dependencies for `.env` file support:
   ```bash
   pip install -r py/requirements.txt
   ```

## Configuration

The client can be configured using **environment variables** or **command-line arguments**. No code changes are required to modify certificate paths.

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `TUNNEL_SERVER_HOST` | Server hostname | `gb.secure2.tunnel.symmetryblack.com` |
| `TUNNEL_SERVER_PORT` | Server port | `443` |
| `TUNNEL_SERVER_CERT` | Path to server certificate for TLS | `~/Library/symblack/certs/tunnel.crt` |
| `TUNNEL_CLIENT_CERT` | Path to client cert+key PEM for mTLS | `~/Library/symblack/certs/client.pem` |
| `TUNNEL_TIMEOUT` | Connection timeout (seconds) | `30` |

### Certificate Files

- **`tunnel.crt`** (Server Certificate) - Used for TLS encryption via certificate pinning. The client will only connect to servers presenting this exact certificate.

- **`client.pem`** (Client Certificate + Key) - Used for mutual TLS (mTLS) authentication. Must contain both the certificate and private key in PEM format.

### Using a .env File

1. Copy the example configuration:
   ```bash
   cp py/.env.example py/.env
   ```

2. Edit `.env` with your certificate paths:
   ```bash
   TUNNEL_SERVER_CERT=/path/to/your/tunnel.crt
   TUNNEL_CLIENT_CERT=/path/to/your/client.pem
   ```

### Command-Line Arguments

Arguments override environment variables:

```bash
python -m py --server-cert /path/to/tunnel.crt --client-cert /path/to/client.pem
```

Run `python -m py --help` for all options:

```
Options:
  --verify, -V           Verify the connection and display connection info
  --server HOST, -s      Server hostname (overrides TUNNEL_SERVER_HOST)
  --port PORT, -p        Server port (overrides TUNNEL_SERVER_PORT)
  --server-cert PATH     Path to server certificate for TLS (overrides TUNNEL_SERVER_CERT)
  --client-cert PATH     Path to client certificate+key PEM for mTLS (overrides TUNNEL_CLIENT_CERT)
  --timeout SECONDS      Connection timeout (overrides TUNNEL_TIMEOUT)
  --verbose, -v          Enable verbose/debug output
  --validate-only        Only validate certificates without connecting
```

## Usage

### Verify Connection

Test that your certificates are valid and the connection works:

```bash
# From the repository root
python -m py --verify

# With verbose output for debugging
python -m py --verify --verbose
```

### Validate Certificates Only

Check if certificates are valid without connecting to the server:

```bash
python -m py --validate-only
```

### Using Custom Certificate Paths

```bash
# Via command-line arguments
python -m py --server-cert /path/to/tunnel.crt --client-cert /path/to/client.pem --verify

# Via environment variables
export TUNNEL_SERVER_CERT=/path/to/tunnel.crt
export TUNNEL_CLIENT_CERT=/path/to/client.pem
python -m py --verify
```

### Programmatic Usage

```python
from py.tls_tunnel_client import TLSTunnelClient
from py.config import TunnelConfig
from pathlib import Path

# Using default configuration (from environment variables)
client = TLSTunnelClient()
success, message = client.verify_connection()
print(message)

# Using custom configuration
config = TunnelConfig(
    server_host="gb.secure2.tunnel.symmetryblack.com",
    server_port=443,
    server_cert_path=Path("/path/to/tunnel.crt"),
    client_cert_path=Path("/path/to/client.pem"),
    timeout=30.0,
)
client = TLSTunnelClient(config)

# Using context manager for automatic cleanup
with client:
    info = client.get_connection_info()
    print(f"Connected: {info}")
```

## Verifying a Successful Connection

A successful connection will display output like this:

```
Connecting to gb.secure2.tunnel.symmetryblack.com:443...
Connection successful!
  Server: gb.secure2.tunnel.symmetryblack.com:443
  TLS Version: TLSv1.3
  Cipher: TLS_AES_256_GCM_SHA384 (256 bits)
  Server CN: org-f222793e-8dee-4dc7-a6c4-e40db8658e05-server-tunnel-2-gb
  Certificate Expires: May 16 02:42:39 2027 GMT
```

This confirms:
- The connection was established
- TLS handshake completed successfully
- Server certificate matched the pinned certificate (tunnel.crt)
- Client certificate was accepted by the server (mTLS authentication)

## Troubleshooting

### Server certificate not found

```
Error: Server certificate not found at '/path/to/tunnel.crt'.
Please verify the file exists and the path is correct.
You can set the path via the TUNNEL_SERVER_CERT environment variable.
```

**Solution:** Verify the file exists and set the correct path:
```bash
ls -la /path/to/tunnel.crt  # Check if file exists
export TUNNEL_SERVER_CERT=/correct/path/to/tunnel.crt
```

### Certificate invalid (not PEM format)

```
Error: Server certificate at '/path/to/tunnel.crt' is invalid:
file does not contain a PEM-encoded certificate.
```

**Solution:** Ensure the file is in PEM format (text format with `-----BEGIN CERTIFICATE-----` header). You can verify with:
```bash
head -1 /path/to/tunnel.crt
# Should show: -----BEGIN CERTIFICATE-----
```

If you have a DER-format certificate, convert it:
```bash
openssl x509 -inform DER -in tunnel.der -out tunnel.crt
```

### Private key missing from client.pem

```
Error: Private key issue in '/path/to/client.pem':
file does not contain a PEM-encoded private key.
The client.pem file should contain both the certificate and private key.
```

**Solution:** The `client.pem` file must contain BOTH the certificate AND private key. If you have them in separate files, combine them:
```bash
cat client.crt client.key > client.pem
```

The file should look like:
```
-----BEGIN CERTIFICATE-----
...certificate data...
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
...key data...
-----END PRIVATE KEY-----
```

### Connection refused or timeout

```
Error: Failed to connect to server:443: connection timed out after 30 seconds.
Check your network connection and verify the server is accessible.
```

**Solution:**
- Check your network connection
- Verify you can reach the server: `ping gb.secure2.tunnel.symmetryblack.com`
- Check if a firewall is blocking port 443
- Try increasing the timeout: `python -m py --timeout 60 --verify`

### TLS handshake failed (certificate verification)

```
Error: TLS handshake failed: Server certificate verification failed...
```

**Solution:** The `tunnel.crt` file does not match the certificate presented by the server. Ensure you have the correct server certificate from your administrator.

### Permission denied

```
Error: Client certificate at '/path/to/client.pem' is invalid:
permission denied - cannot read file.
```

**Solution:** Check file permissions:
```bash
ls -la /path/to/client.pem
chmod 600 /path/to/client.pem  # Fix permissions
```
