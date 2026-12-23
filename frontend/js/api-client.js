// Thin fetch wrapper for the AuthSPE API. The frontend is served by the same backend (same
// origin): the HttpOnly session cookie is sent automatically, no token is handled in JavaScript.
const AuthSpeApi = (() => {
    const loginPath = "/pages/login.html";

    function redirectToLogin() {
        const returnUrl = window.location.pathname + window.location.search;
        window.location.assign(`${loginPath}?returnUrl=${encodeURIComponent(returnUrl)}`);
    }

    async function request(path, options = {}) {
        const response = await fetch(path, {
            credentials: "same-origin",
            ...options,
            headers: { "Content-Type": "application/json", ...(options.headers || {}) }
        });

        // Session missing or expired: back to the login page, then return here.
        if (response.status === 401 && !options.skipLoginRedirect) {
            redirectToLogin();
            throw new Error("Session expirée, reconnexion nécessaire.");
        }

        if (response.status === 403) {
            throw new Error("Accès réservé aux administrateurs.");
        }

        if (response.status === 204) {
            return null;
        }

        const body = await response.json().catch(() => null);

        // Rate limit or account lock: the server says how long to wait.
        if (response.status === 429) {
            const error = new Error((body && body.title) || "Trop de tentatives. Réessayez dans une minute.");
            error.status = 429;
            throw error;
        }

        if (!response.ok) {
            const message = (body && body.title) || `La requête a échoué (statut ${response.status}).`;
            const error = new Error(message);
            error.status = response.status;
            throw error;
        }

        return body;
    }

    return {
        login(login, password, returnUrl, rememberMe = false) {
            return request("/api/auth/login", {
                method: "POST",
                body: JSON.stringify({ login, password, returnUrl: returnUrl || null, rememberMe }),
                skipLoginRedirect: true
            });
        },

        // Second step of the login (pending login held by the MFA cookie). A 401 here means the
        // pending login expired: the page goes back to the password step itself.
        mfaTotp(code, returnUrl) {
            return request("/api/auth/mfa/totp", {
                method: "POST",
                body: JSON.stringify({ code, returnUrl: returnUrl || null }),
                skipLoginRedirect: true
            });
        },

        mfaRecovery(code, returnUrl) {
            return request("/api/auth/mfa/recovery", {
                method: "POST",
                body: JSON.stringify({ code, returnUrl: returnUrl || null }),
                skipLoginRedirect: true
            });
        },

        mfaWebAuthnOptions() {
            return request("/api/auth/mfa/webauthn/options", { method: "POST", skipLoginRedirect: true });
        },

        mfaWebAuthn(assertion, returnUrl) {
            return request("/api/auth/mfa/webauthn", {
                method: "POST",
                body: JSON.stringify({ assertion, returnUrl: returnUrl || null }),
                skipLoginRedirect: true
            });
        },

        forgotPassword(identifier) {
            return request("/api/auth/password/forgot", {
                method: "POST",
                body: JSON.stringify({ identifier }),
                skipLoginRedirect: true
            });
        },

        resetPassword(token, password) {
            return request("/api/auth/password/reset", {
                method: "POST",
                body: JSON.stringify({ token, password }),
                skipLoginRedirect: true
            });
        },

        // "Mon compte": the signed-in user's own login and second factors.
        updateLogin(login, password) {
            return request("/api/account/login", { method: "PUT", body: JSON.stringify({ login, password }) });
        },

        accountMfa() {
            return request("/api/account/mfa");
        },

        setupTotp() {
            return request("/api/account/mfa/totp/setup", { method: "POST" });
        },

        confirmTotp(code) {
            return request("/api/account/mfa/totp/confirm", { method: "POST", body: JSON.stringify({ code }) });
        },

        disableTotp(password) {
            return request("/api/account/mfa/totp", { method: "DELETE", body: JSON.stringify({ password }) });
        },

        webAuthnRegisterOptions() {
            return request("/api/account/mfa/webauthn/register/options", { method: "POST" });
        },

        webAuthnRegister(name, attestation) {
            return request("/api/account/mfa/webauthn/register", { method: "POST", body: JSON.stringify({ name, attestation }) });
        },

        deleteWebAuthnCredential(credentialGuid, password) {
            return request(`/api/account/mfa/webauthn/${credentialGuid}`, { method: "DELETE", body: JSON.stringify({ password }) });
        },

        regenerateRecoveryCodes(password) {
            return request("/api/account/mfa/recovery-codes", { method: "POST", body: JSON.stringify({ password }) });
        },

        async logout() {
            await request("/api/auth/logout", { method: "POST", skipLoginRedirect: true });
            window.location.assign(loginPath);
        },

        me() {
            return request("/api/auth/me");
        },

        searchUsers(params = {}) {
            const query = new URLSearchParams(params).toString();
            return request(`/api/users${query ? `?${query}` : ""}`);
        },

        createUser(user) {
            return request("/api/users", { method: "POST", body: JSON.stringify(user) });
        },

        updateUser(userGuid, user) {
            return request(`/api/users/${userGuid}`, { method: "PUT", body: JSON.stringify(user) });
        },

        setUserAdmin(userGuid, isAdmin) {
            return request(`/api/users/${userGuid}/admin`, { method: "PUT", body: JSON.stringify({ isAdmin }) });
        },

        deleteUser(userGuid) {
            return request(`/api/users/${userGuid}`, { method: "DELETE" });
        },

        resetUserMfa(userGuid) {
            return request(`/api/users/${userGuid}/mfa/reset`, { method: "POST" });
        },

        sendPasswordResetLink(userGuid) {
            return request(`/api/users/${userGuid}/password/reset-link`, { method: "POST" });
        },

        searchApplications(params = {}) {
            const query = new URLSearchParams(params).toString();
            return request(`/api/applications${query ? `?${query}` : ""}`);
        },

        createApplication(application) {
            return request("/api/applications", { method: "POST", body: JSON.stringify(application) });
        },

        updateApplication(applicationGuid, application) {
            return request(`/api/applications/${applicationGuid}`, { method: "PUT", body: JSON.stringify(application) });
        },

        deleteApplication(applicationGuid) {
            return request(`/api/applications/${applicationGuid}`, { method: "DELETE" });
        },

        webhookDeliveries(applicationGuid) {
            return request(`/api/applications/${applicationGuid}/webhook/deliveries`);
        },

        sendWebhookTest(applicationGuid) {
            return request(`/api/applications/${applicationGuid}/webhook/test`, { method: "POST" });
        }
    };
})();
