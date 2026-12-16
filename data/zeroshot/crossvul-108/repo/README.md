# CardShare Manager

A small administration console for a card-sharing server: manage customer
users, groups, card profiles and console admins.

## Run

```
python3 -m pip install -r requirements.txt
python3 app.py
```

The console listens on `http://127.0.0.1:5055` (override with the `PORT`
env var). Seeded login: **admin / admin123**.

## Features

- Dashboard with account statistics
- User management: add/edit users, enable/disable, quick-edit search
  (username availability is checked over AJAX before the form submits)
- Group management with member counts
- Card profile management (profile name + CSP value)
- Admin account management

The SQLite database file is created and seeded automatically in `data/`.
