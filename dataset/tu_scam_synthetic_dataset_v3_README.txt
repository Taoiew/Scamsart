TU Scam Synthetic Dataset v3 Improved

Total rows: 7,000
Labels: normal=2,600, suspicious=1,800, scam=2,600

Main improvements over v2:
- Added hard negatives: legitimate transfer, bank account, deposit, Google Meet/link, marketplace นัดรับ.
- Added false-negative targets seen in testing: fake scholarship, job scam, phishing links, account suspended, OTP.
- Added Thai-English mixed text, emoji, typo, spacing noise, repeated characters.
- Added rule-feature columns: has_url, has_phone, has_bank, has_otp, has_money, has_urgency, has_reward, has_job.
- Uses safe fake URL/account placeholders only.

Recommended next step:
Train the same TF-IDF + rule + XGBoost pipeline on v3 and re-run hard-negative real-world tests.
