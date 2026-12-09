## What and why

## How it was tested
- [ ] unit tests (`make test`) - new code has tests; a bug fix has a test that fails without it
- [ ] e2e (`make e2e`) if it changes what the engine does
- [ ] `make lint` is clean

## Checklist
- [ ] docs updated (README CLI section, `docs/configuration.md`, `CHANGELOG.md`) where user-visible
- [ ] no secrets, real IP addresses or host names (documentation ranges / example.com only)
- [ ] security defaults kept (every request inspected, no docker.sock, network interfaces off by default)
