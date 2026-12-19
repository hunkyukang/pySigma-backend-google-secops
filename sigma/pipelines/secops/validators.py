from .field_types import udm_field_type


def is_valid_udm_field(field_path: str, udm_schema: dict) -> bool:
    """
    Check if a field path is valid according to the UDM schema.

    Args:
        field_path (str): The field path to validate.
        udm_schema (dict): The UDM schema to validate against.

    Returns:
        bool: True if the field path is valid, False otherwise.
    """

    return udm_field_type(field_path, udm_schema) is not None
