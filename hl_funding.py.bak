import argparse
from datetime import datetime, timezone
import json
import sqlite3
import time
import urllib.request

API_URL = "https://api.hyperliquid.xyz/info"
DB_NAME = "hl_funding.db"

# Filters
MIN_OI_USD = 5_000_000.0
MIN_VOL_24H = 1_000_000.0


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS funding_snapshots (
            timestamp_utc TEXT,
            coin TEXT,
            ann_funding REAL,
            mark_px REAL,
            oi_usd REAL,
            vol_24h REAL
        )
    """
    )
    conn.commit()
    conn.close()


def fetch_data():
    # Payload for metaAndAssetCtxs which contains asset contexts and metadata
    payload = {"type": "metaAndAssetCtxs"}
    req = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def process_snapshot(prev_rates):
    try:
        data = fetch_data()
        # The response is typically a list: [meta, [assetContexts...]]
        if not isinstance(data, list) or len(data) < 2:
            print("Unexpected API response structure.")
            return prev_rates

        meta = data[0]
        asset_ctxs = data[1]

        universe = meta.get("universe", [])

        timestamp_utc = (
            datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )

        rows_to_insert = []
        current_display_data = []
        current_rates = {}

        for i, asset_info in enumerate(universe):
            if i >= len(asset_ctxs):
                break
            coin = asset_info.get("name")
            ctx = asset_ctxs[i]

            # Extract fields
            funding_str = ctx.get("funding", "0")
            mark_px_str = ctx.get("markPx", "0")
            open_interest_str = ctx.get("openInterest", "0")
            day_ntl_vlm_str = ctx.get("dayNtlVlm", "0")

            try:
                hourly_funding = float(funding_str)
                mark_px = float(mark_px_str)
                open_interest = float(open_interest_str)
                vol_24h = float(day_ntl_vlm_str)
            except (ValueError, TypeError):
                continue

            # Calculate metrics
            ann_funding = hourly_funding * 24 * 365 * 100  # Percentage
            oi_usd = open_interest * mark_px

            # Apply filters
            if oi_usd >= MIN_OI_USD and vol_24h >= MIN_VOL_24H:
                current_rates[coin] = ann_funding

                # Delta vs previous poll
                delta_str = "N/A"
                if coin in prev_rates:
                    delta = ann_funding - prev_rates[coin]
                    sign = "+" if delta >= 0 else ""
                    delta_str = f"{sign}{delta:.2f}%"

                current_display_data.append(
                    {
                        "coin": coin,
                        "ann_funding": ann_funding,
                        "delta_str": delta_str,
                        "mark_px": mark_px,
                        "oi_usd": oi_usd,
                        "vol_24h": vol_24h,
                    }
                )

                rows_to_insert.append(
                    (
                        timestamp_utc,
                        coin,
                        ann_funding,
                        mark_px,
                        oi_usd,
                        vol_24h,
                    )
                )

        # Batch insert into SQLite
        if rows_to_insert:
            conn = sqlite3.connect(DB_NAME)
            cursor = conn.cursor()
            cursor.executemany(
                """
                INSERT INTO funding_snapshots (timestamp_utc, coin, ann_funding, mark_px, oi_usd, vol_24h)
                VALUES (?, ?, ?, ?, ?, ?)
            """,
                rows_to_insert,
            )
            conn.commit()
            conn.close()

        # Print snapshot to terminal
        print(f"\n--- Snapshot: {timestamp_utc} ---")
        print(
            f"{'COIN':<10} | {'ANN. FUNDING':<14} | {'DELTA':<10} | {'MARK PX':<12} | {'OI (USD)':<14} | {'24H VOL (USD)':<14}"
        )
        print("-" * 84)

        # Sort by annualized funding descending
        current_display_data.sort(
            key=lambda x: x["ann_funding"], reverse=True
        )

        for item in current_display_data:
            print(
                f"{item['coin']:<10} | "
                f"{item['ann_funding']:>12.2f}% | "
                f"{item['delta_str']:>10} | "
                f"{item['mark_px']:>12.4f} | "
                f"${item['oi_usd']:>13,.0f} | "
                f"${item['vol_24h']:>13,.0f}"
            )

        return current_rates

    except Exception as e:
        print(f"Error fetching/processing data: {e}")
        return prev_rates


def main():
    parser = argparse.ArgumentParser(
        description="Hyperliquid Funding Rate Scanner"
    )
    parser.add_argument(
        "--once", action="store_true", help="Run a single scan and exit"
    )
    args = parser.parse_args()

    init_db()
    prev_rates = {}

    if args.once:
        process_schema_rates = process_snapshot(prev_rates)
    else:
        print("Starting continuous Hyperliquid funding scanner (60s loop)...")
        try:
            while True:
                prev_rates = process_snapshot(prev_rates)
                time.sleep(60)
        except KeyboardInterrupt:
            print("\nScanner stopped by user.")


if __name__ == "__main__":
    main()
