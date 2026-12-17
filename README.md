# Secure Insurance Analytics

A simple base project: secure login and insurance data analytics, built with Python, Streamlit and SQLite.

## Run it
1. Install Python 3.10 or newer.
2. `pip install -r requirements.txt`
3. `streamlit run app.py`
4. Create the admin account on the first screen, then add analyst and agent users from the Admin page.

## Features
- Passwords stored as salted PBKDF2 hashes
- Account lock for 5 minutes after 5 failed logins
- Session expires after 15 minutes of inactivity
- Role-based access (admin, analyst, agent)
- Customer name and phone encrypted in the database, masked for non-admins
- Parameterised SQL queries
- Audit log
- Dashboard: loss ratio, premium vs claims, claim frequency by age

## Before real use
This is a learning project. Keep `secret.key` private and backed up (losing it makes the encrypted data unreadable), or set the `INSURANCE_KEY` environment variable instead. Do not commit `secret.key` or `insurance.db` to Git. A real deployment also needs HTTPS and a production database. The sample data is made up.
