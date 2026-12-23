"""The load-test harness runs end to end and reports what Phase 6 asks for."""

from quantumkey import loadtest


def test_percentile_is_nearest_rank():
    samples = [float(v) for v in range(1, 101)]
    assert (loadtest.percentile(samples, 50), loadtest.percentile(samples, 95),
            loadtest.percentile(samples, 99)) == (50.0, 95.0, 99.0)
    assert loadtest.percentile([7.0], 99) == 7.0


def test_a_short_run_reports_throughput_percentiles_and_errors(tmp_path):
    url = "sqlite:///" + (tmp_path / "lt.sqlite3").as_posix()
    # Long enough to record logins even on a loaded machine; no warm-up to discard.
    report = loadtest.run(url, users=2, workers=2, duration=5.0, algorithm="ML-DSA-44", warmup=0.0)
    assert report["logins"] > 0
    assert report["error_rate"] == 0.0 and report["errors"] == {}
    assert report["throughput_logins_per_s"] > 0
    assert report["latency_ms"]["p50"] <= report["latency_ms"]["p95"] <= report["latency_ms"]["p99"]
