from __future__ import annotations

import ssl

from wsus_research_server.app import _configure_wsus_tls_context


def test_wsus_tls_context_keeps_tls12_and_server_2012_r2_ciphers() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _configure_wsus_tls_context(context)

    names = {cipher["name"] for cipher in context.get_ciphers()}
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert "ECDHE-RSA-AES256-SHA384" in names
    assert "ECDHE-RSA-AES128-SHA256" in names
