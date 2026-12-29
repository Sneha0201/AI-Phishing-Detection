// Confirm before logout
function confirmLogout() {
    return confirm("Are you sure you want to logout?");
}

// Show loading message during scanning
function showLoading(button) {
    button.disabled = true;
    button.innerText = "Scanning... Please wait";
}

// Email character counter
function updateCharacterCount() {
    const emailInput = document.getElementById("email_text");
    const counter = document.getElementById("charCount");

    if (emailInput && counter) {
        counter.innerText = emailInput.value.length + " characters";
    }
}