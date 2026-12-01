import pytest


# Upstream disables this unconditionally (bare skipif); the reason is added
# so the skip report states why: it asserts on a live pypi.org timeout.
@pytest.mark.skipif(
    reason="disabled upstream: depends on a live pypi.org request timing out"
)
def test_timeout(script):
    result = script.pip(
        "--timeout", "0.01", "install", "-vvv", "INITools",
        expect_error=True,
    )
    assert (
        "Could not fetch URL https://pypi.org/simple/INITools/: "
        "timed out" in result.stdout
    )
    assert (
        "Could not fetch URL https://pypi.org/simple/: "
        "timed out" in result.stdout
    )
