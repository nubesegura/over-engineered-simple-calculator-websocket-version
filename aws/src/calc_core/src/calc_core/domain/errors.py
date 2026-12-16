"""Domain errors. Business outcomes (divide by zero...) are results, not errors."""


class ValidationError(Exception):
    """The request is malformed and nothing may be stored."""
