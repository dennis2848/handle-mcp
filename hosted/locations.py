"""Public retailer directory. Run in the upstream venv with no account data."""

import asyncio
import json

from handle_mcp.stores.rema1000 import Rema1000Store
from handle_mcp.stores.rema1000.pickup import label


async def main():
    rows = await Rema1000Store()._all_stores()
    print(json.dumps({str(r["id"]): label(r) for r in rows if isinstance(r.get("id"), int)}))


if __name__ == "__main__":
    asyncio.run(main())
