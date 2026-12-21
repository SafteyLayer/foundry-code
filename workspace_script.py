import asyncio
import urllib.request
import json


async def fetch_trending_coins():
    url = "https://api.coingecko.com/api/v3/search/trending"

    def _fetch():
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(req, timeout=10.0) as response:
            return json.loads(response.read().decode())

    try:
        # Run the blocking network call in an executor to keep it async-compatible
        loop = asyncio.get_running_loop()
        data = await loop.run_in_executor(None, _fetch)

        # The CoinGecko trending endpoint returns a list under the 'coins' key
        trending_coins = data.get("coins", [])

        print("Top 3 Trending Coins on CoinGecko:\n")

        # Iterate through the top 3 coins
        for index, item in enumerate(trending_coins[:3], start=1):
            coin = item.get("item", {})
            name = coin.get("name")
            symbol = coin.get("symbol")
            print(f"{index}. {name} ({symbol.upper()})")

    except Exception as e:
        print(f"An error occurred: {e}")


if __name__ == "__main__":
    # Run the async function using asyncio's event loop
    asyncio.run(fetch_trending_coins())
