# tls-tunnel-client

Example clients to connect to TLS Tunnel with mutual TLS (mTLS) authentication and certificate pinning.

## Implementations

- **[Python](py/README.md)** - Python 3.8+ client using `ssl` and `socket` modules
- **TypeScript** - Coming soon

## Quick Start

### Python

```bash
# From the repository root
python -m py --verify
```

See [py/README.md](py/README.md) for detailed setup and configuration instructions.

## Certificate Requirements

Both implementations require:

1. **Server Certificate** (`tunnel.crt`) - Used for TLS encryption via certificate pinning. The client only connects to servers presenting this exact certificate.

2. **Client Certificate + Key** (`client.pem`) - Combined PEM file with your client certificate and private key, used for mutual TLS (mTLS) authentication.

Default certificate locations:
- `~/Library/symblack/certs/tunnel.crt`
- `~/Library/symblack/certs/client.pem`

These paths can be configured via environment variables (see implementation READMEs for details).
