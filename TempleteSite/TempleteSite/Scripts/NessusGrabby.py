import os
import sqlite3
from datetime import datetime, timedelta
import requests
from dotenv import load_dotenv

#authenticate session

load_dotenv()

folder_grab_url = f"https://transcribe.ship.edu:8834/folders"
key = os.getenv("NESSUS_KEY")
secret = os.getenv("NESSUS_SECRET")
formatted_vulns = list()

headers = {
    "X-ApiKeys": f"accessKey={key};secretKey={secret};"
}

response = requests.get(folder_grab_url, headers=headers, verify=False)

if response.status_code == 200:
    folders_data = response.json()

    for folder in folders_data['folders']:
        if folder['name'] == "Weekly Scans":
            folder_id = folder['id']
            print(f"Found 'Weekly Scans' folder with ID: {folder_id}")
    else:
        print("Folder 'Weekly Scans' not found.")
else:
    print("Authentication failed:", response.status_code, response.text)
    
scan_grab_url = f"https://transcribe.ship.edu:8834/scans?folder_id={folder_id}"
#DO NOT LEAVE HERE, IMPLEMENT GRABBING SCAN IDS WITHIN WEEKLY SCANS FOLDER
scan_ids = list()
folder_output = requests.get(scan_grab_url, headers=headers, verify=False)
print(folder_output.json())
folder_output_json = folder_output.json()
scan_ids = list()
if 'scans' in folder_output_json:
    for scan in folder_output_json['scans']:
        scan_ids.append(scan['id'])  
    print(f"Scan IDs in 'Weekly Scans': {scan_ids}")
else:
    print("No scans found in 'Weekly Scans' folder.")
for scan_id in scan_ids:
    scan_results_url = f"https://transcribe.ship.edu:8834/scans/{scan_id}"
    scan_results = requests.get(scan_results_url, headers=headers, verify=False)

    if scan_results.status_code == 200:
        scan_data = scan_results.json()
        vulnerabilities = scan_data.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            cve = vuln.get("cve", "no_cve")
            cvss = str(vuln.get("cvss3_base_score", vuln.get("cvss_base_score", "no_desc")))
            severity = str(vuln.get("severity", "Unknown"))
            description = vuln.get("plugin_name", "No Description Available")
        for host in scan_data.get("hosts", []):
            formatted_vulns.append({
                "CVE": cve,
                "Host": host.get("hostname", host.get("ip", "Unknown")),
                "CVSS": cvss,
                "Severity": severity,
                "Subnet": "Unknown",  # Nessus doesn't provide this directly
                "OwnerEmail": "Unknown",  # Need to determine separately
                "Description": description,
                "Shelved": 0,  # Default to not shelved (False)
                "Deadline": (datetime.utcnow() + timedelta(days=30)).isoformat()
            })
            if formatted_vulns:
                print(formatted_vulns)
    else:
        print(f"Failed to fetch scan {scan_id}: {scan_results.status_code}")

conn = sqlite3.connect("test.db")
cursor = conn.cursor()

for vuln in formatted_vulns:
    #print(vuln)
    try:
        cursor.execute('''
            INSERT INTO Vulnerability (CVE, Host, CVSS_Score, Severity, Subnet, OwnerEmail, Description, Shelved, Deadline)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            vuln["CVE"],
            vuln["Host"],
            vuln["CVSS"],
            vuln["Severity"],
            vuln["Subnet"],
            vuln["OwnerEmail"],
            vuln["Description"],
            vuln["Shelved"],
            vuln["Deadline"]
        ))
    except sqlite3.IntegrityError as e:
        continue

conn.commit()
conn.close()