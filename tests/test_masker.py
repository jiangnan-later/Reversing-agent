from reverse_agent.core.masker import Masker


def test_masks_token_like_value_and_returns_hash():
    masker = Masker()
    result = masker.mask_secret("abcdef1234567890")
    assert result.masked == "abcd***7890"
    assert len(result.sha256) == 64


def test_masks_sensitive_url_query_values():
    masker = Masker()
    text = "https://api.example.com/login?token=abcdef1234567890&user=bob&password=secretpass"
    masked = masker.mask_text(text)
    assert "abcdef1234567890" not in masked
    assert "secretpass" not in masked
    assert "token=abcd***7890" in masked
    assert "password=secr***pass" in masked
    assert "user=bob" in masked


def test_masks_assignment_style_api_keys():
    masker = Masker()
    masked = masker.mask_text('api_key="sk_test_1234567890abcdef"')
    assert "sk_test_1234567890abcdef" not in masked
    assert "api_key=" in masked
