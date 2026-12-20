function loadSample(kind) {
    const box = document.getElementById("msgBox");
    if (!box) return;
    if (kind === "scam") {
        box.value = "Urgent: Your bank account will be blocked. Share OTP immediately.";
    } else if (kind === "arrest") {
        box.value = "This is CBI crime branch. Your Aadhaar is linked to money laundering. Stay on video call for digital arrest.";
    } else {
        box.value = "Hey, are we meeting at the college lab after class today?";
    }
}

function clearForm() {
    const box = document.getElementById("msgBox");
    const resultBox = document.getElementById("resultBox");
    if (box) box.value = "";
    if (resultBox) resultBox.style.display = "none";
}

async function runCheck() {
    const box = document.getElementById("msgBox");
    const btn = document.getElementById("checkBtn");
    const resultBox = document.getElementById("resultBox");
    const statusLabel = document.getElementById("statusLabel");
    const confidenceLabel = document.getElementById("confidenceLabel");

    const text = box.value.trim();
    if (!text) {
        alert("Please enter a message first.");
        return;
    }

    btn.disabled = true;
    btn.textContent = "Checking...";

    try {
        const res = await fetch("/check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text: text })
        });

        const data = await res.json();
        resultBox.style.display = "block";
        resultBox.className = data.is_scam ? "result-box result-scam" : "result-box result-safe";
        statusLabel.textContent = data.status;
        confidenceLabel.textContent = "Category: " + data.category + " | Confidence: " + data.confidence + "%";
    } catch (err) {
        resultBox.style.display = "block";
        resultBox.className = "result-box result-scam";
        statusLabel.textContent = "Could not check message";
        confidenceLabel.textContent = "Make sure python app.py is running in PowerShell.";
    } finally {
        btn.disabled = false;
        btn.textContent = "Check Message";
    }
}