import os

import requests
from shodan import Shodan
from dotenv import load_dotenv

load_dotenv()

key = os.getenv("SHODAN_KEY")
shodan = Shodan(f'{key}')

result = shodan.search(query='org:\'Shippensburg University\'', facets='ip', minify=True, limit=1000)

data = result.get("matches")
good_data = list()
for thing in data:
    if thing.get("vulns"):
        good_data.append(thing)
        print(thing)
    else:
        print("hell nah fr")
all_cves = list()
for thing in good_data:
    all_cves.append(thing.get("vulns"))
    print(thing.get("vulns"))

print("meow")

# url = f"https://api.shodan.io/shodan/host/search?key={key}&query='org:\'Shippensburg University\''"
# 
# response = requests.get(url)
# 
# print(response.json())