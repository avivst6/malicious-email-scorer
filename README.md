# Malicious Email Scorer

A phishing detection system for Gmail, made of two parts:

- **FastAPI scoring server** (`main.py`): scores email text from 0 to 100 by combining a trained NLP classifier with static URL heuristics, and returns a risk level.
- **Gmail add-on** (`frontend/`, Google Apps Script): when the user opens an email, it sends the subject, sender, body and links to the server and shows the result in the Gmail side panel as 🟢 Safe, 🟡 Suspicious or 🔴 Likely phishing.

```
Open email in Gmail → Add-on (Apps Script) → POST /predict (via ngrok) → FastAPI: NLP model + URL heuristics → 🟢 / 🟡 / 🔴 card
```

## Architecture

Scoring is split into two independent signals that are added together (capped at 100). The combined score is mapped to a `risk_level`:

| Score | `risk_level` |
|---|---|
| below 50 | `safe` |
| 50 to below 70 | `suspicious` |
| 70 and above | `phishing` |

`is_phishing` is kept for compatibility and is `true` only for the `phishing` level. The thresholds are `SUSPICIOUS_THRESHOLD` and `PHISHING_THRESHOLD` at the top of `main.py`.

They were chosen from an evaluation on the 20% hold-out test split (3,727 emails). At a score of 70 or more, about 98% of flagged emails are really phishing (precision 0.98) and about 83% of all phishing emails are caught (recall 0.83). Scores between 50 and 70 are mixed: legitimate emails and real phishing both land there, so they are shown as suspicious instead of being called phishing.

### NLP content analysis (Logistic Regression + TF-IDF)

Email body text is transformed with Scikit-Learn’s `TfidfVectorizer` (`max_features=5000`) and classified by a `LogisticRegression` model trained on `Phishing_Email.csv`. At inference time the model’s phishing class probability (0–1) is scaled to a 0–100 **NLP model score**.

Training artifacts:

- `vectorizer.pkl` — fitted TF-IDF vectorizer
- `phishing_model.pkl` — fitted logistic regression classifier

Retrain with:

```powershell
python train_phishing_model.py
```

### URL threat detection (static regex heuristics)

Links in the email are extracted with a regular expression and inspected without calling any external API. The heuristic layer can add up to 60 points for:

- Raw IP addresses in URLs
- Known URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, and similar)
- Suspicious keywords in the domain or path (`login`, `verify`, `password`, and similar)

The two scores are returned separately under `details.nlp_model_score` and `details.link_threat_score` from `POST /predict`.

## Dataset

The model is trained on the **[Phishing Email Detection](https://www.kaggle.com/datasets/subhajournal/phishingemails)** dataset by Cyber Cop (`subhajournal`) on Kaggle. A copy is also mirrored on [Hugging Face](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset), which lists the license as LGPL-3.0.

- File: `Phishing_Email.csv`, about 18,650 emails (18,631 after removing empty rows)
- Columns used: `Email Text` and `Email Type`
- Labels: `Safe Email` (11,322) and `Phishing Email` (7,309)

**The dataset and the trained model files are not in this repository** (`*.csv` and `*.pkl` are in `.gitignore`). To train:

1. Download `Phishing_Email.csv` from Kaggle.
2. Put it in the project root, next to `train_phishing_model.py`.
3. Run `python train_phishing_model.py`. This creates `vectorizer.pkl` and `phishing_model.pkl` in the project root.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python train_phishing_model.py
uvicorn main:app --reload
```

Then send email text to `POST /predict` as JSON: `{ "content": "..." }`. Interactive API docs are at `http://127.0.0.1:8000/docs`.

### Example

Request:

```json
POST /predict
{
  "content": "Your account has been suspended. Verify your password within 24 hours at https://bit.ly/acct-verify to avoid permanent closure."
}
```

Response (`200 OK`, real output from the server):

```json
{
  "email_preview": "Your account has been suspended. Verify your passw...",
  "phishing_probability": 100.0,
  "is_phishing": true,
  "risk_level": "phishing",
  "details": {
    "nlp_model_score": 77.61,
    "link_threat_score": 45
  }
}
```

The link score is 45 because `bit.ly` is a URL shortener (+25) and the path contains `verify` (+20). Empty content returns `400`, and a missing `content` field returns `422`.

The model files are loaded from the same folder as `main.py`, so the server can be started from any directory. If `vectorizer.pkl` or `phishing_model.pkl` is missing, the server refuses to start and tells you to run `python train_phishing_model.py`.

## Running tests

```powershell
pip install -r requirements-dev.txt
python -m pytest
```

The tests need the trained `.pkl` files and are skipped if they are missing.

## Gmail add-on

The add-on in `frontend/` runs on Google's servers, so the API must be reachable from the internet:

1. Start the server: `uvicorn main:app`
2. Expose it: `ngrok http 8000`
3. Set `SERVER_BASE_URL` at the top of `frontend/Code.gs` to the ngrok URL.
4. Paste `Code.gs` and `appsscript.json` into the Apps Script editor and install the add-on through a test deployment.

## Known limitations

- **Domain shift:** the training data is old (largely corporate and mailing-list email), so some modern legitimate emails, such as a job rejection, score between 50 and 70 and are shown as suspicious.
- **Substring matching for URL shorteners:** shorteners are matched as substrings of the domain, so `t.co` also matches `microsoft.com` and adds 25 points to a legitimate link.
- **The sender is not used by the model:** the add-on includes the sender in the text it sends, but there is no dedicated sender or domain check.
- **Local server with no authentication:** the server runs on a local machine and is exposed through ngrok, with no API key or rate limiting. Anyone with the URL can call it, and the add-on only works while the machine and the tunnel are running.

## Future Enhancements

- **VirusTotal API integration** — replace or complement the static URL heuristics with real-time link threat scanning. Each extracted URL would be submitted to VirusTotal so reputation, malware detections, and newly registered domains can raise the link-threat score instead of relying only on regex patterns.
