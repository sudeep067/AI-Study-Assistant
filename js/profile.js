const defaultProfile = {
    name: "User",
    role: "Computer Science Student",
    email: "",
    phone: "",
    avatar: "images/default_profile.png",
    bio: ""
};

const profile = {
    ...defaultProfile,
    ...(readProfile() || {})
};
if (!profile.avatar || profile.avatar === "images/profile.png") {
    profile.avatar = defaultProfile.avatar;
}

const profileForm = document.querySelector("#profileForm");
const editProfileButton = document.querySelector("#editProfileButton");
const cancelProfileButton = document.querySelector("#cancelProfileButton");
const logoutButton = document.querySelector("#logoutButton");

renderProfile(profile);
renderProfileStats();
loadAccountProfile();

editProfileButton?.addEventListener("click", () => {
    fillProfileForm(profile);
    profileForm.hidden = false;
    editProfileButton.hidden = true;
});

cancelProfileButton?.addEventListener("click", () => {
    profileForm.hidden = true;
    editProfileButton.hidden = false;
});

profileForm?.addEventListener("submit", event => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(profileForm).entries());
    Object.assign(profile, values);
    localStorage.setItem("profile", JSON.stringify(profile));
    renderProfile(profile);
    profileForm.hidden = true;
    editProfileButton.hidden = false;
});

logoutButton?.addEventListener("click", () => {
    signOut();
});

async function loadAccountProfile() {
    try {
        const response = await fetch("/api/me");
        if (response.status === 401) return;
        const result = await response.json();
        if (!response.ok) {
            throw new Error(result.error || "Could not load the signed-in user.");
        }
        profile.name = result.user.name;
        profile.email = result.user.email;
        renderProfile(profile);
    } catch (error) {
        console.error("Could not load the signed-in user:", error);
    }
}

async function signOut() {
    try {
        const response = await fetch("/api/logout", { method: "POST" });
        if (!response.ok) {
            const result = await response.json();
            throw new Error(result.error || "Could not sign out.");
        }
        window.location.assign("login.html");
    } catch (error) {
        console.error("Could not sign out:", error);
        window.alert("Could not sign out. Please try again.");
    }
}

function readProfile() {
    try {
        return JSON.parse(localStorage.getItem("profile") || "null");
    } catch (error) {
        return null;
    }
}

function renderProfile(values) {
    document.querySelectorAll("[data-profile-name]").forEach(element => {
        element.textContent = values.name || defaultProfile.name;
    });
    document.querySelectorAll("[data-profile-role]").forEach(element => {
        element.textContent = values.role || defaultProfile.role;
    });
    document.querySelectorAll("[data-profile-avatar]").forEach(element => {
        if (values.avatar) element.src = values.avatar;
        element.alt = `${values.name || defaultProfile.name} profile photo`;
    });
    const bio = document.querySelector("[data-profile-bio]");
    if (bio) bio.textContent = values.bio || "Add a short bio from Edit Profile.";
    const email = document.querySelector("[data-profile-email]");
    if (email) email.textContent = values.email || "Not added";
    const phone = document.querySelector("[data-profile-phone]");
    if (phone) phone.textContent = values.phone || "Not added";
}

function fillProfileForm(values) {
    Object.entries(values).forEach(([key, value]) => {
        const field = profileForm.elements.namedItem(key);
        if (field) field.value = value || "";
    });
}

function renderProfileStats() {
    const chats = readArray("chatHistory");
    const reports = readArray("pyqHistory");
    const sessions = new Set(chats.map(chat => chat.sessionId || "legacy-session"));
    const files = reports.reduce((total, report) => total + (Number(report.fileCount) || 0), 0);
    const values = {
        chats: sessions.size,
        reports: reports.length,
        files
    };
    Object.entries(values).forEach(([key, value]) => {
        const target = document.querySelector(`[data-profile-${key}]`);
        if (target) target.textContent = value;
    });
}

function readArray(key) {
    try {
        const value = JSON.parse(localStorage.getItem(key) || "[]");
        return Array.isArray(value) ? value : [];
    } catch (error) {
        return [];
    }
}
