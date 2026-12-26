"""Extension origin integration: no live URL access."""
from contextlib import asynccontextmanager
import unittest
import httpx
from src.api.main import create_app, TOKEN_HEADER
from src.fusion.risk_fusion import RiskFusionEngine
from src.detectors.url_detector import risk_tier

ID = "a" * 32
ORIGIN = "chrome-extension://" + ID
OTHER = "chrome-extension://" + "b" * 32
TOKEN = "fixture-" + "x" * 36
BASE = "http://127.0.0.1:8000"
PATH = "/api/v1/analyze"


class FixtureURL:
    warning = .65
    high = .8

    def predict(self, url):
        return {"calibrated_score": .2, "raw_score": .2,
                "risk_level": risk_tier(.2, self.warning, self.high),
                "warning_threshold": self.warning, "high_risk_threshold": self.high}


class ExtensionTests(unittest.IsolatedAsyncioTestCase):
    @asynccontextmanager
    async def client(self, extension_id=ID, peer="127.0.0.1"):
        app = create_app(token=TOKEN, extension_id=extension_id,
                         engine_loader=lambda: RiskFusionEngine(FixtureURL()))
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, client=(peer, 50001))
            async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
                yield client

    async def test_exact_extension_authorized(self):
        async with self.client() as client:
            r = await client.post(PATH, json={"urls": ["https://example.com/"]},
                                  headers={"Origin": ORIGIN, TOKEN_HEADER: TOKEN})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers["access-control-allow-origin"], ORIGIN)
            self.assertNotIn("access-control-allow-credentials", r.headers)
            self.assertEqual(r.json()["highest_scored_url_tier"], "LOW_RISK")
            self.assertFalse(r.json()["automatic_blocking"])

    async def test_extension_still_needs_token(self):
        async with self.client() as client:
            r = await client.post(PATH, json={}, headers={"Origin": ORIGIN})
            self.assertEqual(r.status_code, 401)

    async def test_other_extension_and_web_origins_rejected(self):
        async with self.client() as client:
            for origin in (OTHER, "https://example.com", "null", ORIGIN + ".example"):
                r = await client.post(PATH, json={}, headers={"Origin": origin, TOKEN_HEADER: TOKEN})
                self.assertEqual(r.status_code, 403)
                self.assertNotIn("access-control-allow-origin", r.headers)

    async def test_preflight(self):
        async with self.client() as client:
            headers = {"Origin": ORIGIN, "Access-Control-Request-Method": "POST",
                       "Access-Control-Request-Headers": "content-type,x-deadlink-token"}
            r = await client.options(PATH, headers=headers)
            self.assertEqual(r.status_code, 204)
            self.assertEqual(r.headers["access-control-allow-origin"], ORIGIN)
            self.assertEqual(r.headers["access-control-allow-methods"], "POST")
            for patch in ({"Origin": OTHER}, {"Access-Control-Request-Method": "GET"},
                          {"Access-Control-Request-Headers": "authorization"}):
                r = await client.options(PATH, headers={**headers, **patch})
                self.assertEqual(r.status_code, 403)

    async def test_extension_disabled_by_default(self):
        async with self.client(extension_id="") as client:
            r = await client.post(PATH, json={}, headers={"Origin": ORIGIN, TOKEN_HEADER: TOKEN})
            self.assertEqual(r.status_code, 403)

    async def test_nonlocal_peer_denied_even_with_origin(self):
        async with self.client(peer="192.0.2.1") as client:
            r = await client.post(PATH, json={}, headers={"Origin": ORIGIN, TOKEN_HEADER: TOKEN})
            self.assertEqual(r.status_code, 403)

    async def test_health_allowed_and_other_routes_no_cors(self):
        async with self.client() as client:
            r = await client.get("/health", headers={"Origin": ORIGIN})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers["access-control-allow-origin"], ORIGIN)
            r = await client.get("/openapi.json", headers={"Origin": ORIGIN})
            self.assertNotIn("access-control-allow-origin", r.headers)

    async def test_invalid_extension_id(self):
        with self.assertRaises(ValueError):
            create_app(token=TOKEN, extension_id="*")

    async def test_local_cli_without_origin(self):
        async with self.client() as client:
            r = await client.post(PATH, json={}, headers={TOKEN_HEADER: TOKEN})
            self.assertEqual(r.status_code, 200)
            self.assertNotIn("access-control-allow-origin", r.headers)


if __name__ == "__main__":
    unittest.main()
