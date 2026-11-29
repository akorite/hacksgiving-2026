from pathlib import Path

import deploy.setup_sprites as setup


def test_deny_all_policy_is_explicit_wildcard_deny():
    assert setup.deny_all_policy() == {"rules": [{"domain": "*", "action": "deny"}]}


def test_webhook_payload_uses_secret_header_contract():
    payload = setup.webhook_payload("https://butler.example/", "secret")
    assert payload["url"] == "https://butler.example/api/webhooks/telegram"
    assert payload["secret_token"] == "secret"
    assert "callback_query" in payload["allowed_updates"]


def test_probe_covers_connector_paths_without_printing_secrets(monkeypatch):
    monkeypatch.setenv("SPRITES_API_TOKEN", "fly-secret")
    monkeypatch.setenv("TELEGRAM_CONNECTION_ID", "telegram-secret")
    result = setup.probe(dry_run=True)
    text = str(result)
    assert "airlock_self_proxy" in result and "pinecone" in result
    assert "telegram-secret" not in text and "fly-secret" not in text
    assert result["pinecone"]["requires_precreated_index"] is True


def test_smoke_fails_when_live_checks_fail(monkeypatch, capsys):
    called = []

    async def checks(*, detonate):
        called.append(detonate)
        return {"ok": False, "checks": {"airlock_pdf_and_rollback": {"ok": False}}}

    monkeypatch.setattr(setup, "check_deployment", checks)
    assert setup.main(["--smoke"]) != 0
    assert called == [True]
    assert "airlock_pdf_and_rollback" in capsys.readouterr().out


def test_airlock_baseline_does_not_install_browser_runtime():
    root = Path(__file__).resolve().parents[1]
    assert "playwright" not in (root / "deploy" / "airlock-baseline.sh").read_text(encoding="utf-8").lower()
    assert "playwright" not in (root / "pyproject.toml").read_text(encoding="utf-8").lower()
