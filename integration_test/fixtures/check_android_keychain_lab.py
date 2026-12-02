"""Verify server-side results from one Android KeyChain and WebView lab run."""

import re
import sys
from pathlib import Path


lines = Path(sys.argv[1]).read_text().splitlines()

assert sum(
    bool(re.fullmatch(r"paperless POST /accounts/oidc/dex/login/ .*bytes=[1-9]\d*", line))
    for line in lines
) == 2, "WebView must submit the discovered provider form"
assert any(line.startswith("outsider GET /foreign client=True token=False") for line in lines)
assert any(line.startswith("outsider GET /bridge-undefined ") for line in lines)
assert not any(
    line.startswith("outsider ") and ("/api/foreign/" in line or "token=True" in line)
    for line in lines
), "API requests and their token stay at the Paperless origin"
for invalid_server in ("wrong-host", "untrusted"):
    assert f"{invalid_server} client_hello" in lines
    assert f"{invalid_server} client_certificate_present=True" not in lines

assert sum(line.startswith("dex GET /login client=True") for line in lines) == 2
assert sum(
    line.startswith("paperless GET /api/profile/ client=True token=False session=True")
    for line in lines
) == 2
created = [line for line in lines if " POST /api/profile/generate_auth_token/ " in line]
assert len(created) == 1 and "session=True csrf=True" in created[0]
assert any(line.startswith("paperless HEAD /api/profile/ client=True token=True") for line in lines)
assert any(line.startswith("paperless GET /api/documents/1/preview/ client=True token=True") for line in lines)
assert any(line.startswith("paperless GET /api/documents/1/download/ client=True token=True") for line in lines)
assert any(
    re.fullmatch(r"paperless POST /api/documents/post_document/ client=True token=True .*bytes=[1-9]\d{5,}", line)
    for line in lines
)
print("Verified WebView origin, TLS identity, token reuse and creation, and document transfers.")

if '--passwords' in sys.argv[2:]:
    for mode, certificate in ('password', 'False'), ('paperless', 'True'):
        assert any(
            line.startswith(f'{mode} POST /api/token/ client={certificate} token=False ')
            for line in lines
        ), f'Missing password login via {mode}'
        assert any(
            line.startswith(f'{mode} HEAD /api/profile/ client={certificate} token=True ')
            for line in lines
        ), f'Missing authenticated password session via {mode}'
    print('Verified password login with and without a PFX certificate.')
