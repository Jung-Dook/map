import sqlite3

# Connect to your existing database file
conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

# Create a table
cursor.execute("""
    CREATE TABLE IF NOT EXISTS User(
        username varchar(20) PRIMARY KEY,
        password varchar(70)
    );
""")

# AFTER RUNNING FIRST ONE, RUN THIS
# cursor.execute("""
#     INSERT INTO User (username, password)
#     VALUES ("authenticated_user", "bf333b77c3ef845b3efedaab3bc7a4b8687b529dfdbc76502708a2090e87e966");
# """)

# Commit changes and close the connection
conn.commit()
conn.close()

print("Table created successfully!")