import argparse
import datetime
import json
import sqlite3
import sys
import time
import urllib.request

DB_FILE = "hl_funding.db"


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


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS funding_snapshots (
            timestamp_utc TEXT,
            coin TEXT,
            ann_funding REAL,
            mark_px REAL,
            oi_usd REAL,
            vol_24h REAL,
            PRIMARY KEY (timestamp_utc, coin)
        )
    """
    )
    conn.commit()

    # Pre-populate prev_rates from the most recent timestamp in the database
    cursor.execute(
        """
        SELECT coin, ann_funding 
        FROM funding_snapshots 
        WHERE timestamp_utc = (SELECT MAX(timestamp_utc) FROM funding_snapshots)
    """
    )
    prev_rates = {row[0]: row[1] for row in cursor.fetchall()}

    conn.close()
    return prev_rates


def save_snapshot(timestamp_str, valid_assets):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    for coin, ann_rate, mark_px, oi_usd, vol_24h in valid_assets:
        cursor.execute(
            """
            INSERT INTO funding_snapshots (timestamp_utc, coin, ann_funding, mark_px, oi_usd, vol_24h)
            VALUES (?, ?, ?, ?, ?, ?)
        """,
            (timestamp_str, coin, ann_rate, mark_px, oi_usd, vol_24h),
        )

    conn.commit()
    conn.close()


def format_currency(val):
    if val >= 1_000_000_000:
        return f"${val / 1_000_000_000:,.2f}B"
    elif val >= 1_000_000:
        return f"${val / 1_000_000:,.2f}M"
    elif val >= 1_000:
        return f"${val / 1_000:,.2f}K"
    else:
        return f"${val:,.2f}"


def print_table(title, items, prev_rates, is_positive=True):
    print(f"\n{title}")
    print("-" * 115)
    print(
        f"{'Coin':<10} | {'Ann. Funding':<14} | {'Delta':<10} | {'Mark Price':<12} | {'Open Interest':<16} | {'24h Volume':<16}"
    )
    print("-" * 115)

    if not items:
        print(f"{'No matching assets found':<115}")
        return

    next_prev_rates = {}
    for coin, ann_rate, mark_px, oi_usd, vol_24h in items:
        next_prev_rates[coin] = ann_rate
        rate_str = f"{ann_rate:+6.2f}%" if is_positive else f"{ann_rate:6.2f}%"

        # Calculate delta from previous rate
        if coin in prev_rates:
            delta = ann_rate - prev_rates[coin]
            delta_str = f"{delta:+6.2f}%"
        else:
            delta_str = f"{'--':<7}"

        price_str = f"${mark_px:,.4f}" if mark_px < 1 else f"${mark_px:,.2f}"
        oi_str = format_currency(oi_usd)
        vol_str = format_currency(vol_24h)

        print(
            f"{coin:<10} | {rate_str:<14} | {delta_str:<10} | {price_str:<12} | {oi_str:<16} | {vol_str:<16}"
        )
    print("-" * 115)
    return next_prev_rates


def fetch_and_process(prev_rates, top_n=5):
    try:
        data = fetch_hyperliquid_data()
    except Exception as e:
        print(f"Error fetching data from Hyperliquid API: {e}")
        return None, None, prev_rates

    if not isinstance(data, list) or len(data) < 2:
        print("Unexpected response structure from API.")
        return None, None, prev_rates

    universe = data[0].get("universe", [])
    asset_ctxs = data[1]

    valid_assets = []

    for meta, ctx in zip(universe, asset_ctxs):
        coin = meta.get("name")
        funding_rate_str = ctx.get("funding")
        mark_px_str = ctx.get("markPx")
        open_interest_str = ctx.get("openInterest")
        day_ntl_vlm_str = ctx.get("dayNtlVlm")

        if (
            coin
            and funding_rate_str
            and mark_px_str
            and open_interest_str
            and day_ntl_vlm_str
        ):
            try:
                hourly_rate = float(funding_rate_str)
                ann_funding = hourly_rate * 24 * 365 * 100
                mark_px = float(mark_px_str)
                open_interest = float(open_interest_str)
                day_volume = float(day_ntl_vlm_str)

                oi_usd = open_interest * mark_px

                # Filters: >= $5M USD open interest and >= $1M 24h volume
                if oi_usd >= 5_000_000 and day_volume >= 1_000_000:
                    valid_assets.append(
                        (coin, ann_funding, mark_px, oi_usd, day_volume)
                    )
            except ValueError:
                continue

    if not valid_assets:
        print(
            "No assets met the liquidity thresholds (OI >= $5M, Vol >= $1M)."
        )
        return None, None, prev_rates

    # Save snapshot to database using ISO-8601 Z string format
    timestamp_str = (
        datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S") + "Z"
    )
    save_snapshot(timestamp_str, valid_assets)

    # Sort assets by annualized funding rate
    valid_assets.sort(key=lambda x: x[1], reverse=True)

    top_positive = valid_assets[:top_n]
    top_negative = sorted(valid_assets, key=lambda x: x[1])[:top_n]

    print(f"\n[{timestamp_str}] Live Perpetual Funding Rates (Filtered)")
    print(f"Total matching assets: {len(valid_assets)}")

    # Print top positive
    next_prev_pos = print_table(
        f"Top {top_n} Highest Positive Annualized Funding Rates",
        top_positive,
        prev_rates,
        is_positive=True,
    )

    # Print top negative
    next_prev_neg = print_table(
        f"Top {top_n} Lowest Negative Annualized Funding Rates",
        top_negative,
        prev_rates,
        is_positive=False,
    )

    # Combine next_prev dictionaries from both tables
    next_prev_rates = prev_rates.copy()
    if next_prev_pos:
        next_prev_rates.update(next_prev_pos)
    if next_prev_neg:
        next_prev_rates.update(next_prev_neg)

    return top_positive, top_negative, next_prev_rates


def main():
    parser = argparse.ArgumentParser(
        description="Hyperliquid Perpetual Funding Rate Monitor"
    )
    parser.add_argument(
        "--once", action="store_true", help="Run once and exit"
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Polling interval in seconds (default: 60)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Limit how many positive and negative rows are printed (default: 5)",
    )
    args = parser.parse_args()

    prev_rates = init_db()

    if args.once:
        fetch_and_process(prev_rates, top_n=args.top)
    else:
        print(
            f"Starting Hyperliquid funding rate monitor (interval: {args.interval}s, top: {args.top})... Press Ctrl+C to exit."
        )
        try:
            while True:
                _, _, next_prev_rates = fetch_and_process(prev_rates, top_n=args.top)
                if next_prev_rates:
                    prev_rates = next_prev_rates
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\nExiting monitor. Goodbye!")


if __name__ == "__main__":
    main()
