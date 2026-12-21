import json
import urllib.request


def fetch_hyperliquid_data():
    url = "https://api.hyperliquid.xyz/info"
    payload = json.dumps({"type": "metaAndAssetCtxs"}).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0",
        },
        method="POST",
    )

    with urllib.request.urlopen(req) as response:
        return json.loads(response.read().decode("utf-8"))


def format_currency(val):
    if val >= 1_000_000_000:
        return f"${val / 1_000_000_000:,.2f}B"
    elif val >= 1_000_000:
        return f"${val / 1_000_000:,.2f}M"
    elif val >= 1_000:
        return f"${val / 1_000:,.2f}K"
    else:
        return f"${val:,.2f}"


def print_table(title, items, is_positive=True):
    print(f"\n{title}")
    print("-" * 95)
    print(
        f"{'Coin':<10} | {'Ann. Funding':<14} | {'Mark Price':<12} | {'Open Interest':<16} | {'24h Volume':<16}"
    )
    print("-" * 95)

    if not items:
        print(f"{'No matching assets found':<95}")
        return

    for coin, ann_rate, mark_px, oi_usd, vol_24h in items:
        rate_str = f"{ann_rate:+6.2f}%" if is_positive else f"{ann_rate:6.2f}%"
        price_str = f"${mark_px:,.4f}" if mark_px < 1 else f"${mark_px:,.2f}"
        oi_str = format_currency(oi_usd)
        vol_str = format_currency(vol_24h)

        print(
            f"{coin:<10} | {rate_str:<14} | {price_str:<12} | {oi_str:<16} | {vol_str:<16}"
        )


def main():
    try:
        data = fetch_hyperliquid_data()
    except Exception as e:
        print(f"Error fetching data from Hyperliquid API: {e}")
        return

    if not isinstance(data, list) or len(data) < 2:
        print("Unexpected response structure from API.")
        return

    universe = data[0].get("universe", [])
    asset_ctxs = data[1]

    funding_data = []

    for meta, ctx in zip(universe, asset_ctxs):
        coin = meta.get("name")
        funding_rate_str = ctx.get("funding")
        mark_px_str = ctx.get("markPx")
        open_interest_str = ctx.get("openInterest")
        day_ntl_vlm_str = ctx.get("dayNtlVlm")

        if all(
            [
                coin,
                funding_rate_str,
                mark_px_str,
                open_interest_str,
                day_ntl_vlm_str,
            ]
        ):
            try:
                hourly_rate = float(funding_rate_str)
                annualized_rate = hourly_rate * 24 * 365 * 100

                mark_px = float(mark_px_str)
                open_interest = float(open_interest_str)
                oi_usd = open_interest * mark_px
                day_ntl_vlm = float(day_ntl_vlm_str)

                # Apply filters: Open Interest >= $5M and 24h Volume >= $1M
                if oi_usd >= 5_000_000 and day_ntl_vlm >= 1_000_000:
                    funding_data.append(
                        (coin, annualized_rate, mark_px, oi_usd, day_ntl_vlm)
                    )
            except ValueError:
                continue

    # Sort by annualized rate descending
    funding_data.sort(key=lambda x: x[1], reverse=True)

    top_positive = [item for item in funding_data if item[1] > 0][:5]
    # To get lowest negative, look at the end of the sorted list (ascending) or reverse sort ascending negatives
    negatives = [item for item in funding_data if item[1] < 0]
    negatives.sort(key=lambda x: x[1])  # most negative first
    top_negative = negatives[:5]

    print_table(
        "Top 5 Highest Positive Annualized Funding Rates (OI >= $5M, Vol >= $1M)",
        top_positive,
        is_positive=True,
    )
    print_table(
        "Top 5 Lowest Negative Annualized Funding Rates (OI >= $5M, Vol >= $1M)",
        top_negative,
        is_positive=False,
    )


if __name__ == "__main__":
    main()
