"""Offline API tests using an injected fixture engine."""
import unittest
import json
from contextlib import asynccontextmanager
import httpx

from src.api.main import create_app, MAX_BODY_BYTES, TOKEN_HEADER
from src.fusion.risk_fusion import RiskFusionEngine
from src.detectors.url_detector import risk_tier

TOKEN = "test-fixture-token-" + "x" * 32
BASE = "http://127.0.0.1:8000"
ENDPOINT = "/api/v1/analyze"
URL = "https://example.com/"


class URLFixture:
    warning = .65
    high = .8

    def predict(self, url):
        score = .9 if "/high" in url else .2
        return {"raw_score": score, "calibrated_score": score,
                "risk_level": risk_tier(score, self.warning, self.high),
                "warning_threshold": self.warning, "high_risk_threshold": self.high}


class EngineFailure:
    text_load_state = "DISABLED"
    reputation_load_state = "DISABLED"

    def assess(self, **payload):
        raise RuntimeError("private fixture exception content")


class APITests(unittest.IsolatedAsyncioTestCase):
    @asynccontextmanager
    async def client(self, *, engine=None, peer="127.0.0.1"):
        if engine is None:
            engine = RiskFusionEngine(URLFixture(), text_load_state="DISABLED", reputation_load_state="DISABLED")
        app = create_app(token=TOKEN, engine_loader=lambda: engine)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, client=(peer, 50001))
            async with httpx.AsyncClient(transport=transport, base_url=BASE,
                                         headers={TOKEN_HEADER: TOKEN}) as client:
                yield client

    async def test_health(self):
        async with self.client() as client:
            r = await client.get("/health")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["url_model"], "READY")
            self.assertFalse(r.json()["automatic_blocking"])
            self.assertEqual(r.headers["cache-control"], "no-store")
            self.assertEqual(r.json()["reputation_module"], "DISABLED")

    async def test_analysis_preserves_fusion(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, json={"urls": [URL], "body": "Private sample"})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["highest_scored_url_tier"], "LOW_RISK")
            self.assertEqual(r.json()["text_evidence"]["status"], "UNAVAILABLE")
            self.assertIsNone(r.json()["message_verdict"])
            self.assertFalse(r.json()["automatic_blocking"])
            self.assertNotIn(URL, r.text)
            self.assertNotIn("Private sample", r.text)

    async def test_warning_preserved_on_partial_input(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, json={"urls": ["not-url", "https://example.invalid/high"]})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["url_policy_status"], "URL_WARNING_PRESENT")
            self.assertFalse(r.json()["url_coverage"]["complete"])

    async def test_empty_request(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, json={})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["url_policy_status"], "NO_URLS_PROVIDED")

    async def test_wrong_token(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, json={}, headers={TOKEN_HEADER: "wrong"})
            self.assertEqual(r.status_code, 401)
            self.assertEqual(r.headers["cache-control"], "no-store")

    async def test_missing_token(self):
        async with self.client() as client:
            del client.headers[TOKEN_HEADER]
            self.assertEqual((await client.post(ENDPOINT, json={})).status_code, 401)

    async def test_nonlocal_peer(self):
        async with self.client(peer="192.0.2.10") as client:
            self.assertEqual((await client.get("/health")).status_code, 403)

    async def test_external_host(self):
        async with self.client() as client:
            self.assertEqual((await client.get("/health", headers={"Host": "other.example"})).status_code, 403)

    async def test_external_origin(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, json={}, headers={"Origin": "https://other.example"})
            self.assertEqual(r.status_code, 403)
            self.assertNotIn("access-control-allow-origin", r.headers)

    async def test_same_origin(self):
        async with self.client() as client:
            self.assertEqual((await client.post(ENDPOINT, json={}, headers={"Origin": BASE})).status_code, 200)

    async def test_invalid_field_types_and_extra_fields_redacted(self):
        async with self.client() as client:
            for data in ({"urls": "private secret"}, {"urls": [123]}, {"body": ["secret"]},
                         {"unrecognized": "private secret"}, {"subject": None}):
                with self.subTest(data=data):
                    r = await client.post(ENDPOINT, json=data)
                    self.assertEqual(r.status_code, 422)
                    self.assertEqual(r.json(), {"detail": "Invalid analysis request. Check field types and limits."})

    async def test_malformed_json_redacted(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, content=b'{"body":"private secret"', headers={"Content-Type": "application/json"})
            self.assertEqual(r.status_code, 422)
            self.assertNotIn("private secret", r.text)

    async def test_field_limits(self):
        async with self.client() as client:
            for data in ({"urls": [URL] * 21}, {"urls": ["x" * 8193]}, {"body": "x" * 100001},
                         {"subject": "x" * 51000, "body": "x" * 50000}):
                self.assertEqual((await client.post(ENDPOINT, json=data)).status_code, 422)

    async def test_content_type(self):
        async with self.client() as client:
            self.assertEqual((await client.post(ENDPOINT, content="{}")).status_code, 415)

    async def test_body_limit_content_length(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, content=b"x" * (MAX_BODY_BYTES + 1), headers={"Content-Type": "application/json"})
            self.assertEqual(r.status_code, 413)

    async def test_body_limit_streamed(self):
        async def pieces():
            for _ in range(5):
                yield b"x" * (MAX_BODY_BYTES // 4)
        async with self.client() as client:
            r = await client.post(ENDPOINT, content=pieces(), headers={"Content-Type": "application/json"})
            self.assertEqual(r.status_code, 413)

    async def test_compressed_body(self):
        async with self.client() as client:
            r = await client.post(ENDPOINT, json={}, headers={"Content-Encoding": "gzip"})
            self.assertEqual(r.status_code, 415)

    async def test_query_rejected(self):
        async with self.client() as client:
            self.assertEqual((await client.post(ENDPOINT + "?url=private", json={})).status_code, 400)

    async def test_inference_error_redacted(self):
        async with self.client(engine=EngineFailure()) as client:
            r = await client.post(ENDPOINT, json={})
            self.assertEqual(r.status_code, 500)
            self.assertNotIn("private fixture exception", r.text)

    async def test_openapi_local(self):
        async with self.client() as client:
            r = await client.get("/openapi.json")
            self.assertEqual(r.status_code, 200)
            self.assertIn(ENDPOINT, r.json()["paths"])
            self.assertNotIn(TOKEN, r.text)
            self.assertEqual((await client.get("/docs")).status_code, 404)

    async def test_weak_token_startup_fails(self):
        app = create_app(token="weak", engine_loader=lambda: None)
        with self.assertRaises(RuntimeError):
            async with app.router.lifespan_context(app):
                pass


if __name__ == "__main__":
    unittest.main()
