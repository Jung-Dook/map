import os

from datetime import datetime, timedelta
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

formatted_vulns = list()
for dictionary in good_data:
    for vuln in dictionary.get("vulns").keys():
        current_vuln = dictionary.get("vulns").get(vuln)
        formatted_vulns.append({
            "CVE": vuln,
            "Host": dictionary.get("ip_str"),
            "CVSS": current_vuln.get("cvss"),
            "Severity": "Not Yet",
            "Subnet": "Unknown",
            "OwnerEmail": "Not Yet",
            "Description": current_vuln.get("summary"),
            "Shelved": "False",
            "Deadline": (datetime.utcnow() + timedelta(days=30)).isoformat()
        })

for formatted_vuln in formatted_vulns:
    print(formatted_vuln)