# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)

async def main() -> None:
    client = QSPClientAsync(host="127.0.0.1", port=9033)
    await client.connect()
    await client.close()

if __name__ == "__main__":
    asyncio.run(main())
