from botocore import UNSIGNED

from calc_cli.common.auth import cognito_client


def testcognito_client_is_unsigned_and_needs_no_aws_credentials() -> None:
    # The public app client only calls InitiateAuth, which takes no AWS credentials. An unsigned
    # client never walks the credential chain, so a broken local AWS profile cannot break the CLI.
    client = cognito_client("us-east-2")

    assert client.meta.config.signature_version is UNSIGNED  # type: ignore[attr-defined]
    assert client.meta.region_name == "us-east-2"  # type: ignore[attr-defined]
