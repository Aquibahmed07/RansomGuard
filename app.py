from flask import Flask, render_template, request, session, redirect, url_for, flash
import joblib
import numpy as np

app = Flask(__name__)
app.secret_key = 'abcd123'

# Load model artifacts
model = joblib.load('malware_model.pkl')
scaler = joblib.load('scaler.pkl')
label_encoder = joblib.load('label_encoder.pkl')
feature_names = joblib.load('feature_names.pkl')

users = {}

# ---------------- HOME ----------------
@app.route('/')
def home():
    return render_template('home.html')

# ---------------- REGISTER ----------------
@app.route('/user_registration', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm = request.form['confirm_password']

        if password != confirm:
            flash("Passwords do not match", "error")
            return redirect(url_for('register'))

        if username in users:
            flash("User already exists", "error")
            return redirect(url_for('register'))

        users[username] = password
        flash("Registration successful. Please login.", "success")
        return redirect(url_for('login'))

    return render_template('user_registration.html')

# ---------------- LOGIN ----------------
@app.route('/user_login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if username in users and users[username] == password:
            session['username'] = username
            flash("Login successful", "success")
            return redirect(url_for('index'))
        else:
            flash("Invalid credentials", "error")
            return redirect(url_for('login'))

    return render_template('user_login.html')

# ---------------- INDEX ----------------
@app.route('/index')
def index():
    if 'username' not in session:
        flash("Please login first", "error")
        return redirect(url_for('login'))

    return render_template('index.html', features=feature_names)

# ---------------- PREDICT ----------------
@app.route('/predict', methods=['POST'])
def predict():
    if 'username' not in session:
        return redirect(url_for('login'))

    try:
        feature_values = []

        # Maintain feature order
        for feature in feature_names:
            value = float(request.form[feature])
            feature_values.append(value)

        data = np.array(feature_values).reshape(1, -1)

        data_scaled = scaler.transform(data)

        prediction = model.predict(data_scaled)[0]
        predicted_label = label_encoder.inverse_transform([prediction])[0]

        attack_info = {

    "F3": ("Adware (Low Risk / Potentially Unwanted Application)",
           "Adware displays unwanted advertisements and may slightly affect user privacy, but it does not directly damage system files.",
           "Review app permissions carefully and uninstall unnecessary applications."),

    "F4": ("Ransomware (Critical Risk)",
           "Encrypts device data and demands ransom payment for recovery.",
           "Maintain backups and avoid installing unknown applications."),

    "F9": ("Keylogger (High Risk)",
           "Records keystrokes to steal passwords and sensitive information.",
           "Enable two-factor authentication and avoid granting SMS permissions."),

    "F10": ("Rootkit (Critical Risk)",
            "Hides malicious processes and bypasses detection mechanisms.",
            "Keep operating system updated and avoid modified firmware."),

    "F11": ("Botnet (High Risk)",
            "Turns device into part of a remote-controlled attack network.",
            "Use firewall protection and monitor network traffic.")
}

        name, description, prevention = attack_info.get(
            predicted_label,
            ("Unknown", "Unknown malware type", "Use updated security software.")
        )

        return render_template(
            "result.html",
            family_code=predicted_label,
            attack_name=name,
            description=description,
            prevention=prevention
        )

    except Exception as e:
        return f"Error occurred: {str(e)}"

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.pop('username', None)
    flash("Logged out successfully", "info")
    return redirect(url_for('home'))

if __name__ == "__main__":
    app.run(debug=True)