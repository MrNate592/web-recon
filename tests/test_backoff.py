from webrecon.backoff import BlockTracker, detect_block


def test_detect_block_flags_429_regardless_of_headers():
    assert detect_block(429) == "rate_limited_429"


def test_detect_block_flags_403_with_cloudflare_server_header():
    assert detect_block(403, {"Server": "cloudflare"}) == "waf_block_cloudflare"


def test_detect_block_flags_403_with_cf_ray_header():
    assert detect_block(403, {"CF-RAY": "abc123-DFW"}) == "waf_block_cloudflare"


def test_detect_block_flags_403_with_waf_title():
    assert detect_block(403, {}, title="Attention Required! | Cloudflare") == "waf_block_cloudflare"


def test_detect_block_ignores_bare_403_with_no_waf_signal():
    # An ordinary access-controlled endpoint, not a block -- already
    # captured via Endpoint.auth_required, shouldn't also show up here.
    assert detect_block(403, {"Server": "nginx"}) is None


def test_detect_block_ignores_normal_statuses():
    assert detect_block(200) is None
    assert detect_block(404) is None


def test_block_tracker_give_up_after_one_skips_immediately():
    tracker = BlockTracker(give_up_after=1)
    assert not tracker.should_skip("api.example.com")
    tracker.record("api.example.com", "rate_limited_429", 429)
    assert tracker.should_skip("api.example.com")
    assert len(tracker.events) == 1
    assert tracker.events[0].host == "api.example.com"
    assert tracker.events[0].reason == "rate_limited_429"
    assert tracker.events[0].status_code == 429


def test_block_tracker_give_up_after_n_requires_n_records():
    tracker = BlockTracker(give_up_after=3)
    tracker.record("api.example.com", "waf_block_cloudflare", 403)
    tracker.record("api.example.com", "waf_block_cloudflare", 403)
    assert not tracker.should_skip("api.example.com")
    tracker.record("api.example.com", "waf_block_cloudflare", 403)
    assert tracker.should_skip("api.example.com")


def test_block_tracker_hosts_are_independent():
    tracker = BlockTracker(give_up_after=1)
    tracker.record("blocked.example.com", "rate_limited_429", 429)
    assert tracker.should_skip("blocked.example.com")
    assert not tracker.should_skip("fine.example.com")
