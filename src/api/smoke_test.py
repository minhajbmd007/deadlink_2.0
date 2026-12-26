"""Exercise the real local API with harmless example inputs (no token printed)."""
import json
import os
import time

import httpx

BASE = "http://127.0.0.1:8000"
ENDPOINT = "/api/v1/analyze"


def main():
    token = os.environ.get("DEADLINK_API_TOKEN")
    if not token:
        raise SystemExit("Set DEADLINK_API_TOKEN in this terminal first.")
    with httpx.Client(base_url=BASE, trust_env=False, timeout=20.0) as client:
        for _ in range(20):
            try:
                health = client.get("/health")
                health.raise_for_status()
                break
            except (httpx.ConnectError, httpx.ConnectTimeout):
                time.sleep(1)
        else:
            raise SystemExit("Local server did not start on 127.0.0.1:8000.")
        state = health.json()
        print("Health:", json.dumps(state, indent=2))
        assert state["status"] == "ready" and state["url_model"] == "READY"
        denied = client.post(ENDPOINT, json={})
        assert denied.status_code == 401
        assert denied.headers.get("cache-control") == "no-store"
        headers = {"X-DeadLink-Token": token}
        res = client.post(ENDPOINT, headers=headers, json={
            "urls": ["https://example.com/"],
            "subject": "Meeting", "body": "The project review is on Monday.",
        })
        res.raise_for_status()
        result = res.json()
        assert result["url_coverage"]["scored"] == 1
        assert result["url_coverage"]["complete"] is True
        assert result["automatic_blocking"] is False
        assert result["message_verdict"] is None
        assert result["fused_probability"] is None
        assert result["text_evidence"]["status"] == "EXPERIMENTAL_EVIDENCE", "Text module not ready."
        if os.environ.get("DEADLINK_ENABLE_REPUTATION") == "1":
            assert result["url_evidence"][0]["reputation"]["status"] in {"LISTED", "NOT_LISTED"}, "Reputation module not ready."
        summary = {
            "url_policy_status": result["url_policy_status"],
            "highest_scored_url_tier": result["highest_scored_url_tier"],
            "url_coverage": result["url_coverage"],
            "text_status": result["text_evidence"]["status"],
            "raw_text_score": result["text_evidence"]["raw_score"],
            "reputation": result["url_evidence"][0]["reputation"],
            "automatic_blocking": result["automatic_blocking"],
        }
        print("Combined assessment:", json.dumps(summary, indent=2, allow_nan=False))
        invalid = client.post(ENDPOINT, headers=headers, json={"urls": 123})
        assert invalid.status_code == 422
        assert invalid.headers.get("cache-control") == "no-store"
        print("PASS: unauthorized requests rejected; combined analysis returned; invalid input rejected.")
        print("Functional API smoke test only; not phishing detection accuracy.")


if __name__ == "__main__":
    main()
