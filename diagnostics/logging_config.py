# MIT License © 2025 Motohiro Suzuki

import logging


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
    )
