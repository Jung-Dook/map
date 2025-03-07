import sqlite3

# Connect to your existing database file
conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

# Create a table
cursor.execute("""
    ALTER TABLE Vulnerability
    ADD Host varchar(50);
""")

# cursor.execute("""
#     INSERT INTO Vulnerability (
#     CVE, CVSS_Score, Subnet, OwnerEmail, Shelved, Description, Severity, Deadline)
#     VALUES ("Joe", 4.2, "Boug Bim", "josephmeowsman@army.mil", 0, "uhhhhhhhhhhh", "Critcal", "LOL NAH")""")

# Commit changes and close the connection
conn.commit()
conn.close()

print("Table created successfully!")