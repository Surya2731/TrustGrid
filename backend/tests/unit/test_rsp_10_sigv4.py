"""RSP-10: AWS requests are signed as AWS says."""

from datetime import UTC, datetime

from trustgrid.response.live.sigv4 import signed

# From AWS's own signing test suite (github.com/awslabs/aws-c-auth, tests/aws-signing-test-suite/
# v4/post-x-www-form-urlencoded). The key is the example that AWS publishes for this.
KEY_ID = "AKIDEXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"  # noqa: S105
BODY = b"Param1=value1"
SIGNATURE = "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b"


def test_rsp_10_signature_is_the_one_aws_publishes() -> None:
    found = signed(
        "example.amazonaws.com",
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": "13",
            "X-Amz-Content-Sha256": (
                "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"
            ),
        },
        BODY,
        key_id=KEY_ID,
        secret=SECRET,
        region="us-east-1",
        service="service",
        now=datetime(2015, 8, 30, 12, 36, tzinfo=UTC),
    )
    assert found["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=content-length;content-type;host;x-amz-content-sha256;x-amz-date, "
        f"Signature={SIGNATURE}"
    )
    assert found["X-Amz-Date"] == "20150830T123600Z"
    assert SECRET not in str(found)
