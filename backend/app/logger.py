import json
import logging
import sys
from datetime import datetime


class JsonFormatter(logging.Formatter):
    def format(self, record):
        log_record = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "message": record.getMessage(),
        }

        # Include extra fields passed via logger.extra
        if hasattr(record, "extra_data"):
            for k, v in record.extra_data.items():
                log_record[k] = v

        return json.dumps(log_record)


# Create logger
logger = logging.getLogger("securelink")
logger.setLevel(logging.INFO)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(JsonFormatter())

logger.addHandler(handler)
logger.propagate = False


def log_event(message: str, **extra):
    """
    Log an event with optional extra structured data.
    Automatically redacts sensitive values (e.g., destinations).
    """

    # Auto-redaction
    if "destination" in extra:
        extra["destination"] = "[REDACTED]"

    logger.info(message, extra={"extra_data": extra})
