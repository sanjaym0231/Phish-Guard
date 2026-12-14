# PhishGuard – Explainable Phishing URL Risk Scanner

PhishGuard is a lightweight Flask web application that evaluates URLs using transparent heuristic checks. It assigns a risk score, explains the signals that contributed to the score, and stores recent scans locally.

## Features
- URL risk scoring with Low Risk, Suspicious, and High Risk verdicts
- Explainable checks for HTTPS, URL length, suspicious terms, subdomains, shortening services, and other URL patterns
- Local scan history stored in JSON
- Dashboard with scan statistics
- Responsive dark cybersecurity interface
- No external API key or paid service required

## Tech stack
Python, Flask, HTML5, CSS3, Jinja2, JSON

## Run locally
1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Create and activate a virtual environment:
   - Windows: `py -m venv .venv` then `.venv\\Scripts\\activate`
   - macOS/Linux: `python3 -m venv .venv` then `source .venv/bin/activate`
4. Install dependencies: `pip install -r requirements.txt`
5. Start the app: `python app.py`
6. Open `http://127.0.0.1:5000` in your browser.

## Important security note
This is an educational, rule-based URL screening prototype. It does not fetch or execute submitted URLs, query threat-intelligence feeds, or use a trained machine-learning model. A low-risk result is not proof that a website is safe. Do not use it as the sole basis for security decisions. Before deployment, replace the Flask secret key, disable debug mode, add input/rate limits, and use a production WSGI server.

## Suggested CV entry
**PhishGuard – Explainable Phishing URL Risk Scanner** | Python, Flask, HTML, CSS, JSON
- Developed a Flask-based web application to assess suspicious URLs using explainable heuristic security checks.
- Implemented risk scoring and categorized results with transparent detection signals.
- Built a responsive security dashboard and persistent local scan history without requiring paid APIs.

## Future improvements
- Integrate a reputable threat-intelligence API
- Add a validated dataset and evaluate precision, recall, and false-positive rate
- Add user authentication and role-based access
- Add automated tests and deploy with production security settings

## License
For educational and portfolio use.
