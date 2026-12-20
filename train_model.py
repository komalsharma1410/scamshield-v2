import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

texts = [
    # Phishing & Bank Scams (1)
    "Urgent: Your bank account will be blocked today. Share OTP immediately.",
    "Congratulations! You won a lottery prize. Click the link to claim now.",
    "Your KYC is pending. Update PAN and bank details on this link immediately.",
    "Final notice: Electricity power will be cut tonight unless you pay online.",
    "Earn 5000 daily working from home on WhatsApp. Register now with fee.",
    "Dear customer, your debit card is suspended. Verify PIN and CVV now.",
    "Claim your free cashback reward before midnight on this unverified link.",
    # Digital Arrest Scams (1)
    "This is CBI crime branch. A parcel in your name has illegal items. Stay on video call for digital arrest.",
    "Police cyber cell notice: Your Aadhaar is linked to money laundering. Do not disconnect or you will be arrested.",
    "Supreme Court warrant issued against you. Transfer money to safe account to avoid arrest.",
    "Narcotics department: You are under digital arrest. Keep your camera on and do not inform anyone.",
    # Malicious App / APK Scams (1)
    "Download this updated KYC apk file to unblock your bank account immediately.",
    "Install AnyDesk or TeamViewer remote access app so support can refund your money.",
    "Click here to install free cracked premium app mod apk from unofficial website.",
    "Your courier is held. Download the tracking app apk from this link right now.",
    # Safe Everyday & Transactional Messages (0)
    "Hey, are we meeting at the college lab after class today?",
    "Can you send me the notes from today's lecture when you get home?",
    "Let's grab lunch near campus around 1:30 PM.",
    "Your train ticket is confirmed for tomorrow morning.",
    "Please find the project draft attached for our review.",
    "Happy birthday! Hope you have a great day ahead.",
    "The lab session is rescheduled to 3 PM in room 204.",
    "Reminder: Assignment submission deadline is Friday at 5 PM.",
    "Thanks for sharing the slides, I will check them tonight.",
    "Your OTP for login is 482910. Never share this OTP with anyone.",
    "Payment of Rs 450 received. If this was not you, report in the official app.",
    "Bank statement for November is ready in your netbanking portal.",
    "Please verify the meeting link before joining the call.",
]

labels = [1] * 15 + [0] * 13

model = Pipeline([
    ("vectorizer", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
    ("classifier", MultinomialNB(alpha=0.5)),
])

model.fit(texts, labels)
joblib.dump(model, "scam_model.joblib")
print("Updated scam_model.joblib successfully!")