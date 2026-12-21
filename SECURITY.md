# Security Policy

## Reporting Vulnerabilities

Report security issues via email to jason@speedheathens.com. Do not open public issues for security vulnerabilities.

## Scope

This application monitors local infrastructure and binds to 0.0.0.0. It should only be exposed on trusted networks or behind authentication. It does not implement its own auth layer.

## Known Considerations

- The server reads `/var/log/auth.log` (requires appropriate read permissions)
- Threat DB stored in `/tmp/` (world-readable by default)
- No authentication on API endpoints or WebSocket
- Service health checks may expose timing information about internal services
- `runCommand` in security-collector executes shell commands (ufw/iptables status only)
