"""Detector unit tests: positives, benign look-alikes, placeholders."""

from layer_grave_digger.detectors import (
    is_placeholder,
    redact_value,
    scan_text,
    sensitive_kind,
)

AWS_ID = "AKIA" + "7Q2M9XK4P8W3ZN5R"
GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
GITLAB_TOKEN = "glpat-" + "A1b2C3d4E5f6G7h8I9j0"
SLACK_TOKEN = "xox" + "b-123456789012-abcdefghijkl"
NPM_TOKEN = "npm_" + "Xk7Qa29Lm4Pz8Rt6Vw1Ys5Nb3Hj0Cd"
PRIVATE_HEADER = "-" * 5 + "BEGIN " + "RSA PRIVATE KEY" + "-" * 5
ENTROPY_TOKEN = "Xk7$mQ2!vR9@pL4#wZ&nT5*yH3qW8e"


def detectors_for(path: str, text: str) -> set[str]:
    return {hit.detector for hit in scan_text(path, text).hits}


def test_aws_access_key_id_positive():
    hits = scan_text("config.txt", f"key={AWS_ID}\n")
    assert "aws-access-key-id" in {h.detector for h in hits.hits}


def test_github_gitlab_slack_npm_tokens_positive():
    text = f"{GITHUB_TOKEN}\n{GITLAB_TOKEN}\n{SLACK_TOKEN}\n{NPM_TOKEN}\n"
    found = detectors_for("tokens.txt", text)
    assert {"github-token", "gitlab-token", "slack-token", "npm-token"} <= found


def test_private_key_header_positive():
    text = PRIVATE_HEADER + "\nU1lOVEgUVElDLURFTU8=\n"
    assert "private-key" in detectors_for("id_rsa", text)


def test_generic_password_assignment_positive():
    found = detectors_for(".env", "DB_PASSWORD=S0me-Real-Password-9\nPORT=8080\n")
    assert "secret-assignment" in found


def test_placeholder_values_do_not_fire():
    assert is_placeholder("changeme")
    assert is_placeholder("your-key-here-for-example")
    assert is_placeholder("${API_KEY}")
    assert is_placeholder("xxxxxxxx")
    text = "API_KEY=your-key-here-for-example\nDB_PASSWORD=changeme\n"
    assert scan_text(".env", text).hits == []


def test_env_example_file_never_fires_on_name():
    text = "DB_PASSWORD=S0me-Real-Password-9\n"
    result = scan_text(".env.example", text)
    assert result.sensitive is None
    # Generic assignment can still fire on content; the filename rule must not.
    assert "env-file-secret" not in {h.detector for h in result.hits}


def test_benign_env_without_secrets_no_hits():
    assert scan_text(".env", "PORT=8080\nHOST=db.example.test\n").hits == []


def test_entropy_positive_and_hash_negatives():
    found = detectors_for("notes.txt", f"blob: {ENTROPY_TOKEN}\n")
    assert "high-entropy-string" in found

    sha_like = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    uuid_like = "123e4567-e89b-12d3-a456-426614174000"
    repeated = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    benign = f"sha={sha_like}\nuuid={uuid_like}\nword={repeated}\n"
    assert "high-entropy-string" not in detectors_for("notes.txt", benign)


def test_entropy_respects_threshold():
    result = scan_text("notes.txt", f"x={ENTROPY_TOKEN}\n", entropy_threshold=7.0)
    assert "high-entropy-string" not in {h.detector for h in result.hits}


def test_url_without_password_does_not_fire():
    found = detectors_for(
        "app.py", "url = 'https://user@db.example.test:5432/app'\n"
    )
    assert "url-password" not in found
    found_with = detectors_for(
        "app.py", "url = 'postgres://svc:S0mePassword9@db.example.test/app'\n"
    )
    assert "url-password" in found_with


def test_redaction_hides_value_but_keeps_shape():
    redacted = redact_value(GITHUB_TOKEN)
    assert GITHUB_TOKEN not in redacted
    assert "len " in redacted and "sha256:" in redacted


def test_sensitive_kind_anchored_matching():
    assert sensitive_kind("/app/.env") == "env-file"
    assert sensitive_kind("/app/.env.example") is None
    assert sensitive_kind("/root/.ssh/id_rsa.pub") is None
    assert sensitive_kind("/root/.ssh/id_rsa") == "ssh-private-key-file"
    assert sensitive_kind("/app/not-id_rsa") is None
    assert sensitive_kind("/root/.docker/config.json") == "docker-config-file"
    assert sensitive_kind("/etc/config.json") is None
    assert sensitive_kind("/home/user/.kube/config") == "kubeconfig-file"


def test_docker_config_auth_content_backed():
    with_auth = '{"auths": {"ghcr.io": {"auth": "dXNlcjpwYXNzLXdpdGgtMTIzNC0x"}}}\n'
    assert "docker-config-auth" in detectors_for("/root/.docker/config.json", with_auth)
    without = '{"auths": {}}\n'
    assert scan_text("/root/.docker/config.json", without).hits == []


def test_kubeconfig_and_netrc_markers():
    kube = "users:\n- name: x\n  user:\n    token: abcdefghij123456\n"
    # A bare token field is a generic secret assignment; the kubeconfig
    # marker is the fallback label when no generic key matches.
    assert detectors_for("/home/u/.kube/config", kube) & {
        "kubeconfig-secret",
        "secret-assignment",
    }
    kube_key = "users:\n- name: x\n  user:\n    client-key-data: abcdefghij123456\n"
    assert "kubeconfig-secret" in detectors_for("/home/u/.kube/config", kube_key)
    netrc = "machine db.example.test login svc password S0mePassw0rd9\n"
    assert "netrc-password" in detectors_for(".netrc", netrc)


def test_git_credentials_url_marker():
    text = "https://svc:Sup3rSecret9@git.example.test\n"
    found = detectors_for(".git-credentials", text)
    # The URL-password pattern is the stronger label; the credential-file
    # marker is the fallback when no pattern matches.
    assert found & {"url-password", "git-credentials-url"}
