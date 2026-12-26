"""Local dashboard routes and existing API protections."""
import json
import unittest
from contextlib import asynccontextmanager
import httpx

from src.api.main import create_app, TOKEN_HEADER, DASHBOARD_DIR
from src.fusion.risk_fusion import RiskFusionEngine
from src.detectors.url_detector import risk_tier

TOKEN = "fixture_" + "x" * 40
BASE = "http://127.0.0.1:8000"
ENDPOINT = "/api/v1/analyze"


class FakeUrl:
    warning = .65
    high = .8

    def predict(self, url):
        s = .2
        return {"raw_score":s,"calibrated_score":s,"risk_level":risk_tier(s,self.warning,self.high),
                "warning_threshold":self.warning,"high_risk_threshold":self.high}


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    @asynccontextmanager
    async def client(self, peer="127.0.0.1"):
        app = create_app(token=TOKEN, extension_id="a"*32,
                         engine_loader=lambda:RiskFusionEngine(FakeUrl()))
        async with app.router.lifespan_context(app):
            transport=httpx.ASGITransport(app=app,client=(peer,50000))
            async with httpx.AsyncClient(transport=transport,base_url=BASE) as client:
                yield client

    async def test_dashboard_page_headers(self):
        async with self.client() as client:
            res=await client.get("/dashboard")
            self.assertEqual(res.status_code,200)
            self.assertIn("DEADLINK",res.text)
            self.assertNotIn(TOKEN,res.text)
            self.assertIn("connect-src 'self'",res.headers["content-security-policy"])
            self.assertIn("frame-ancestors 'none'",res.headers["content-security-policy"])
            self.assertEqual(res.headers["cache-control"],"no-store")
            self.assertEqual(res.headers["x-frame-options"],"DENY")

    async def test_fixed_assets(self):
        async with self.client() as client:
            for name,ctype in (("dashboard.css","text/css"),("dashboard.mjs","text/javascript"),
                               ("client.mjs","text/javascript"),("icon.png","image/png")):
                res=await client.get("/dashboard/assets/"+name)
                self.assertEqual(res.status_code,200)
                self.assertIn(ctype,res.headers["content-type"])
                self.assertEqual(res.content,(DASHBOARD_DIR/name).read_bytes())

    async def test_no_arbitrary_files(self):
        async with self.client() as client:
            for path in ("/dashboard/assets/unknown.txt","/dashboard/assets/%2e%2e%2fmain.py","/dashboard/main.py"):
                res=await client.get(path)
                self.assertEqual(res.status_code,404)

    async def test_nonlocal_peer(self):
        async with self.client(peer="192.0.2.1") as client:
            self.assertEqual((await client.get("/dashboard")).status_code,403)

    async def test_external_host_and_origin_denied(self):
        async with self.client() as client:
            for headers in ({"Host":"attacker.example"},{"Origin":"https://attacker.example"}):
                self.assertEqual((await client.get("/dashboard",headers=headers)).status_code,403)

    async def test_dashboard_same_origin_authenticated(self):
        async with self.client() as client:
            r=await client.post(ENDPOINT,json={"urls":["https://example.com/"]},
                                headers={"Origin":BASE,TOKEN_HEADER:TOKEN})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()["highest_scored_url_tier"],"LOW_RISK")
            self.assertFalse(r.json()["automatic_blocking"])
            self.assertIsNone(r.json()["message_verdict"])

    async def test_dashboard_still_requires_token(self):
        async with self.client() as client:
            self.assertEqual((await client.post(ENDPOINT,json={},headers={"Origin":BASE})).status_code,401)

    async def test_extension_origin_preserved(self):
        async with self.client() as client:
            origin="chrome-extension://"+"a"*32
            r=await client.post(ENDPOINT,json={},headers={"Origin":origin,TOKEN_HEADER:TOKEN})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.headers["access-control-allow-origin"],origin)
            page=await client.get("/dashboard",headers={"Origin":origin})
            self.assertNotIn("access-control-allow-origin",page.headers)


if __name__ == "__main__":
    unittest.main()
