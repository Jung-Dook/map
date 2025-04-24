import os
import sqlite3

from datetime import datetime, timedelta
from shodan import Shodan
from dotenv import load_dotenv
from sendemail import sendEmail

def get_severity(severity):
    for level in severdict.keys():
        if severity >= level:
            return severdict.get(level)

def determine_subnet(ip_str):
    split = ip_str.split(".")
    if split[0] == "204" and split[1] == "235":
        return 'KLN'
    subnet_str = split[2]
    #print(subnet_str)
    subnet = int(subnet_str)
    if 128 <= subnet <= 131:
        return '.128'
    if 36 <= subnet <= 39:
        return '.36'
    if 64 <= subnet <= 67:
        return '.64'
    if 28 <= subnet <= 31:
        return '.28'
    if 32 <= subnet <= 35:
        return '.32'
    else:
        return subnet
    
load_dotenv()

key = os.getenv("SHODAN_KEY")
shodan = Shodan(f'{key}')

severdict = {
    9.0 : "Critical",
    7.0 : "High",
    4.0 : "Medium",
    0.0 : "Low"
}

email_dict = {
    '.128' : "mfcubb@sufoundation.org",
    '.36' : "tcboyum@ship.edu",
    '.64' : "mfluther@ship.edu",
    '.28' : "cwkegerreis@ship.edu",
    '.32' : "whp@ship.edu",
    'KLN' : "whp@ship.edu",
}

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
        cvss = current_vuln.get("cvss")
        severity = get_severity(cvss)
        subnet = determine_subnet(dictionary.get("ip_str"))
        formatted_vulns.append({
            "CVE": vuln,
            "Host": dictionary.get("ip_str"),
            "CVSS": cvss,
            "Severity": severity,
            "Subnet": subnet,
            "OwnerEmail": email_dict.get(subnet, "whp@ship.edu"),
            "Description": current_vuln.get("summary"),
            "Port": dictionary.get("port"),
            "Shelved": "False",
            "Deadline": (datetime.utcnow() + timedelta(days=30)).isoformat(),
            "Resolved": 0,
            "Resolved_By": "N/A"
        })

conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

for vuln in formatted_vulns:
    try:
        cursor.execute('''
            INSERT INTO Vulnerability (CVE, Host, CVSS_Score, Severity, Subnet, OwnerEmail, Description, Shelved, Deadline, Port, Resolved, Resolved_By)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            vuln["CVE"],
            vuln["Host"],
            vuln["CVSS"],
            vuln["Severity"],
            vuln["Subnet"],
            vuln["OwnerEmail"],
            vuln["Description"],
            vuln["Shelved"],
            vuln["Deadline"],
            vuln["Port"],
            vuln["Resolved"],
            vuln["Resolved_By"]
        ))
        if vuln["Severity"] == "Critical":
            sendEmail(vuln["OwnerEmail"], vuln["Description"])
    except sqlite3.IntegrityError as e:
        continue

conn.commit()
conn.close()