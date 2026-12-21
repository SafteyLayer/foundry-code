import urllib.request
import json


def main():
    top_stories_url = (
        "https://hacker-news.firebaseio.com/v0/topstories.json?print=pretty"
    )

    try:
        # Fetch top story IDs
        with urllib.request.urlopen(top_stories_url) as response:
            story_ids = json.loads(response.read().decode())

        # Take the top 5
        top_5_ids = story_ids[:5]

        print("Top 5 Hacker News Stories:\n" + "=" * 30)

        for i, story_id in enumerate(top_5_ids, 1):
            story_url = f"https://hacker-news.firebaseio.com/v0/item/{story_id}.json?print=pretty"
            with urllib.request.urlopen(story_url) as story_response:
                story_data = json.loads(story_response.read().decode())

            title = story_data.get("title", "No Title")
            score = story_data.get("score", 0)

            print(f"{i}. {title}")
            print(f"   Score: {score} points\n")

    except Exception as e:
        print(f"An error occurred while fetching data from Hacker News: {e}")


if __name__ == "__main__":
    main()
