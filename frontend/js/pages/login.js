Vue.createApp({
    data() {
        return {
            // "password", then "mfa" when the account has a second factor.
            step: "password",
            email: "",
            password: "",
            rememberMe: false,
            // Set by /oauth/logout when no application return address applies.
            loggedOut: new URLSearchParams(window.location.search).has("loggedOut"),
            // Set by the reset page once the new password is saved.
            passwordReset: new URLSearchParams(window.location.search).has("passwordReset"),
            mfaMethods: [],
            // "totp" or "recovery": which code the second step asks for.
            codeMode: "totp",
            code: "",
            errorMessage: "",
            connectedUser: null,
            isSubmitting: false,
            webAuthnSupported: AuthSpeWebAuthn.isSupported()
        };
    },
    computed: {
        returnUrl() {
            // The server validates returnUrl (local paths only) and sends it back as redirectUrl.
            return new URLSearchParams(window.location.search).get("returnUrl");
        },
        forgotPasswordUrl() {
            return "./forgot-password.html"
                + (this.returnUrl ? `?returnUrl=${encodeURIComponent(this.returnUrl)}` : "");
        },
        offersTotp() {
            return this.mfaMethods.includes("totp");
        },
        offersWebAuthn() {
            return this.mfaMethods.includes("webauthn") && this.webAuthnSupported;
        },
        offersRecovery() {
            return this.mfaMethods.includes("recovery");
        }
    },
    methods: {
        async submitLogin() {
            this.errorMessage = "";
            this.loggedOut = false;
            this.passwordReset = false;
            this.isSubmitting = true;
            try {
                const response = await AuthSpeApi.login(this.email, this.password, this.returnUrl, this.rememberMe);
                if (response.mfaRequired) {
                    this.startMfa(response.mfaMethods || []);
                } else {
                    this.signedIn(response);
                }
            } catch (error) {
                // 429 (too many attempts) and 503 (overloaded) carry their own message.
                this.errorMessage = error.status === 429 || error.status === 503
                    ? error.message
                    : "Email ou mot de passe incorrect.";
            } finally {
                this.isSubmitting = false;
            }
        },
        startMfa(methods) {
            this.step = "mfa";
            this.password = "";
            this.mfaMethods = methods;
            this.code = "";
            this.codeMode = methods.includes("totp") ? "totp" : "recovery";
            this.$nextTick(() => this.$refs.code && this.$refs.code.focus());
        },
        async submitCode() {
            this.errorMessage = "";
            this.isSubmitting = true;
            try {
                const user = this.codeMode === "totp"
                    ? await AuthSpeApi.mfaTotp(this.code, this.returnUrl)
                    : await AuthSpeApi.mfaRecovery(this.code, this.returnUrl);
                this.signedIn(user);
            } catch (error) {
                this.handleMfaError(error);
            } finally {
                this.isSubmitting = false;
            }
        },
        async useSecurityKey() {
            this.errorMessage = "";
            this.isSubmitting = true;
            try {
                const options = await AuthSpeApi.mfaWebAuthnOptions();
                let assertion;
                try {
                    assertion = await AuthSpeWebAuthn.get(options);
                } catch (error) {
                    this.errorMessage = AuthSpeWebAuthn.describeError(error);
                    return;
                }
                this.signedIn(await AuthSpeApi.mfaWebAuthn(assertion, this.returnUrl));
            } catch (error) {
                this.handleMfaError(error);
            } finally {
                this.isSubmitting = false;
            }
        },
        switchCodeMode(mode) {
            this.codeMode = mode;
            this.code = "";
            this.errorMessage = "";
            this.$nextTick(() => this.$refs.code && this.$refs.code.focus());
        },
        handleMfaError(error) {
            this.errorMessage = error.message;
            this.code = "";
            // Pending login expired or too many attempts: start again from the password.
            if (error.status === 401) {
                this.backToPassword();
                this.errorMessage = error.message;
            }
        },
        backToPassword() {
            this.step = "password";
            this.mfaMethods = [];
            this.code = "";
            this.errorMessage = "";
        },
        signedIn(user) {
            if (user.redirectUrl) {
                window.location.assign(user.redirectUrl);
            } else if (user.isAdmin) {
                window.location.assign("/pages/users.html");
            } else {
                this.connectedUser = user;
                this.password = "";
                this.code = "";
            }
        },
        async logout() {
            await AuthSpeApi.logout();
        }
    }
}).mount("#app");
