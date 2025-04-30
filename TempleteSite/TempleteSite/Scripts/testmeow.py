import sqlite3

# Connect to your existing database file
vuln = list()
for x in range (1,500):
    vuln.append(
        {
            "CVE": x,
            "Host": x,
            "CVSS": x,
            "Severity": "severity",
            "Subnet": f"{x}subnet",
            "OwnerEmail": f"{x}@ship.edu",
            "Description": f"{x} description",
            "Port": f"{x}port",
            "Shelved": "False",
            "Deadline": "N/A",
            "Resolved": 0,
            "Resolved_By": "N/A"
        }
    )
    
# Create a table
conn = sqlite3.connect("fake_data.db")
cursor = conn.cursor()

cursor.execute('''
        INSERT INTO User (username, password)
        VALUES ("authenticated_user", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8");
        ''')

conn.commit()
conn.close()
