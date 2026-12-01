from fastapi.testclient import TestClient

from byoai.agent_context_cache import console


def test_unbuilt_console_page_for_browsers_text_for_scripts(app, tmp_path, monkeypatch):
    monkeypatch.setattr(console, "STATIC_DIR", tmp_path / "none")
    monkeypatch.setattr(console, "INDEX_FILE", tmp_path / "none" / "index.html")
    c = TestClient(app)
    res = c.get("/console/default/fleet", headers={"Accept": "text/html"})
    assert res.status_code == 503
    assert res.headers["content-type"].startswith("text/html")
    assert "Download Shield" in res.text
    res = c.get("/console/default/fleet", headers={"Accept": "*/*"})
    assert res.status_code == 503
    assert res.headers["content-type"].startswith("text/plain")
