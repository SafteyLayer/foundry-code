import urllib.request

try:
    req = urllib.request.Request(
        "https://www.wikipedia.org/", 
        headers={"User-Agent": "Mozilla/5.0"}
    )
    response = urllib.request.urlopen(req, timeout=5)
    print(response.status)
except Exception as e:
    print(f"Error: {e}")
