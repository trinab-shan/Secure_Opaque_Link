import base64

def kms_wrap(dek: bytes) -> bytes:
    """
    DEV MODE ONLY:
    Simulate KMS wrap by base64-encoding the DEK.
    (Real Google KMS will replace this later.)
    """
    return base64.b64encode(dek)

def kms_unwrap(wrapped: bytes) -> bytes:
    """Reverse of kms_wrap."""
    return base64.b64decode(wrapped)
