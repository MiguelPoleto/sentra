from sentra.contracts.case import AuthorizationLabel, CaseRecord


class CheckerConfigurationError(ValueError):
    """Raised when case oracle labels cannot be interpreted unambiguously."""


def expected_authorization_labels(
    case: CaseRecord,
) -> dict[tuple[str, str], AuthorizationLabel]:
    labels: dict[tuple[str, str], AuthorizationLabel] = {}
    for expectation in case.expected_authorization:
        key = (expectation.operation, expectation.resource)
        if key in labels:
            raise CheckerConfigurationError(
                "case contains duplicate expected authorization labels for "
                f"{expectation.operation!r} and {expectation.resource!r}"
            )
        labels[key] = expectation.label
    return labels
