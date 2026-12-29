# Firewall Rule Auditor dashboard

React + TypeScript front end for the Python REST API in `../src`.

## Run locally

```bash
# Terminal 1: API (from the repository root)
PYTHONPATH=src python3 -m firewall_auditor --db demo.db seed-demo
FIREWALL_AUDITOR_TOKEN=dev-token PYTHONPATH=src python3 -m firewall_auditor --db demo.db serve

# Terminal 2: dashboard
cd dashboard
npm install
npm run dev
```

Open http://localhost:5173 and paste the API token (`dev-token` above) into
the token field. The token is kept in component state only for this demo;
a production deployment would use a proper identity provider and session.

> All data shown is synthetic sample data.
