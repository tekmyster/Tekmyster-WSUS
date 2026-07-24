from __future__ import annotations

import unittest

from hypothesis import given, settings
from hypothesis import strategies as st

from wsus_research_server.normalization import normalize_payload
from wsus_research_server.plugins_builtin.soap_scaffold import parse_request_xml


class PayloadPropertyTests(unittest.TestCase):
    @settings(max_examples=75, deadline=None)
    @given(st.binary(max_size=4096))
    def test_normalization_is_deterministic_and_preserves_original_identity(
        self, payload: bytes
    ) -> None:
        first = normalize_payload(payload)
        second = normalize_payload(payload)
        self.assertEqual(first, second)
        self.assertEqual(first["original_bytes"], len(payload))
        self.assertEqual(len(first["original_sha256"]), 64)

    @settings(max_examples=75, deadline=None)
    @given(st.binary(max_size=4096))
    def test_safe_xml_probe_never_raises_for_arbitrary_bytes(self, payload: bytes) -> None:
        result = parse_request_xml(payload)
        self.assertTrue(result is None or hasattr(result, "tag"))

    @settings(max_examples=30, deadline=None)
    @given(
        st.sampled_from([b"<!DOCTYPE", b"<!ENTITY", b"<!doctype", b"<!entity"]),
        st.binary(max_size=256),
    )
    def test_dtd_and_entity_markers_are_always_rejected(self, marker: bytes, suffix: bytes) -> None:
        self.assertIsNone(parse_request_xml(marker + suffix))
        normalized = normalize_payload(marker + suffix)
        self.assertEqual(normalized["format"], "unsafe-xml-like")
