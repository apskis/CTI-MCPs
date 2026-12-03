"""Personal Key Vault secret names for Shodan, Falcon, Splunk, and urlscan."""

from vault_names import resolve_key_vault_user, secret_candidates


def test_shared_name_without_user(monkeypatch):
    monkeypatch.delenv("KEY_VAULT_USER", raising=False)
    assert secret_candidates("SHODAN_API_KEY", "shodan-api-key") == ["shodan-api-key"]
    assert secret_candidates("NVD_API_KEY", "nvd-api-key") == ["nvd-api-key"]
    assert secret_candidates("URLSCAN_API_KEY", "urlscan-api-key") == ["urlscan-api-key"]


def test_personal_name_for_shodan_falcon_splunk(monkeypatch):
    monkeypatch.setenv("KEY_VAULT_USER", "jsmith")
    assert secret_candidates("SHODAN_API_KEY", "shodan-api-key") == [
        "shodan-api-key-jsmith",
        "shodan-api-key",
    ]
    assert secret_candidates("FALCON_CLIENT_ID", "falcon-client-id") == [
        "falcon-client-id-jsmith",
        "falcon-client-id",
    ]
    assert secret_candidates("FALCON_CLIENT_SECRET", "falcon-client-secret") == [
        "falcon-client-secret-jsmith",
        "falcon-client-secret",
    ]
    assert secret_candidates("FALCON_BASE_URL", "falcon-base-url") == [
        "falcon-base-url-jsmith",
        "falcon-base-url",
    ]
    assert secret_candidates("AUTH_HEADER", "splunk-auth-header") == [
        "splunk-auth-header-jsmith",
        "splunk-auth-header",
    ]
    assert secret_candidates("URLSCAN_API_KEY", "urlscan-api-key") == [
        "urlscan-api-key-jsmith",
        "urlscan-api-key",
    ]
    assert secret_candidates("NVD_API_KEY", "nvd-api-key") == ["nvd-api-key"]


def test_invalid_user_is_ignored(monkeypatch):
    monkeypatch.setenv("KEY_VAULT_USER", "j smith")
    user, err = resolve_key_vault_user()
    assert user == ""
    assert err
    assert secret_candidates("SHODAN_API_KEY", "shodan-api-key") == ["shodan-api-key"]
