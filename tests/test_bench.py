"""The benchmark harness runs and reports the measurements the docs cite."""

from quantumkey.bench import bench_variant


def test_bench_reports_login_with_and_without_a_session(tmp_path):
    result = bench_variant("ML-DSA-44", 2, tmp_path)
    protocol = result["protocol_ms"]
    assert {"login_end_to_end", "login_end_to_end_in_session"} <= set(protocol)
    # The session skips the Argon2id derivation, which dominates a cold login.
    assert protocol["login_end_to_end_in_session"]["median_ms"] < protocol["login_end_to_end"]["median_ms"]


def test_bench_runs_on_the_configured_database(tmp_path):
    from tests.helpers import database_url

    url = database_url(tmp_path)  # PostgreSQL when QK_TEST_DATABASE_URL is set
    result = bench_variant("ML-DSA-44", 2, tmp_path, database_url=url)
    assert result["server_database"] == ("postgresql" if url.startswith("postgresql") else "sqlite")
    if url.startswith("postgresql"):
        assert result["server_row_bytes_per_account"] > 1312  # at least one public key per account
