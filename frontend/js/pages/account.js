Vue.createApp({
    data() {
        return {
            currentUser: null,
            mfa: null,
            newLogin: "",
            errorMessage: "",
            successMessage: "",
            isBusy: false,
            // TOTP setup in progress: { secret, otpAuthUri, qrCodeDataUri }.
            totpSetup: null,
            totpCode: "",
            newKeyName: "",
            webAuthnSupported: AuthSpeWebAuthn.isSupported(),
            // Recovery codes just issued: shown once, until the user dismisses them.
            recoveryCodes: null,
            copied: false,
            // Password confirmation dialog: { title, confirmLabel, run(password) }.
            passwordPrompt: null,
            promptPassword: "",
            promptError: ""
        };
    },
    async mounted() {
        try {
            this.currentUser = await AuthSpeApi.me();
            this.newLogin = this.currentUser.login;
            await this.reload();
        } catch (error) {
            this.errorMessage = error.message;
        }
    },
    methods: {
        async reload() {
            this.mfa = await AuthSpeApi.accountMfa();
        },
        async run(action, successMessage) {
            this.errorMessage = "";
            this.successMessage = "";
            this.isBusy = true;
            try {
                await action();
                await this.reload();
                if (successMessage) {
                    this.successMessage = successMessage;
                }
            } catch (error) {
                this.errorMessage = error.message;
            } finally {
                this.isBusy = false;
            }
        },
        showRecoveryCodes(response) {
            if (response && response.recoveryCodes) {
                this.recoveryCodes = response.recoveryCodes;
                this.copied = false;
            }
        },

        // --- TOTP ---
        startTotpSetup() {
            return this.run(async () => {
                this.totpSetup = await AuthSpeApi.setupTotp();
                this.totpCode = "";
                this.$nextTick(() => this.$refs.totpCode && this.$refs.totpCode.focus());
            });
        },
        cancelTotpSetup() {
            this.totpSetup = null;
            this.totpCode = "";
        },
        confirmTotp() {
            return this.run(async () => {
                this.showRecoveryCodes(await AuthSpeApi.confirmTotp(this.totpCode));
                this.totpSetup = null;
                this.totpCode = "";
            }, "Application d'authentification activée.");
        },
        disableTotp() {
            this.askPassword("Désactiver l'application d'authentification", "Désactiver", async (password) => {
                await AuthSpeApi.disableTotp(password);
                this.successMessage = "Application d'authentification désactivée.";
            });
        },

        // --- WebAuthn ---
        addSecurityKey() {
            const name = this.newKeyName.trim();
            if (!name) {
                this.errorMessage = "Donnez un nom à la clé (par exemple « Clé USB » ou « Ordinateur portable »).";
                return;
            }
            return this.run(async () => {
                const options = await AuthSpeApi.webAuthnRegisterOptions();
                let attestation;
                try {
                    attestation = await AuthSpeWebAuthn.create(options);
                } catch (error) {
                    throw new Error(AuthSpeWebAuthn.describeError(error));
                }
                this.showRecoveryCodes(await AuthSpeApi.webAuthnRegister(name, attestation));
                this.newKeyName = "";
            }, "Clé de sécurité ajoutée.");
        },
        removeSecurityKey(credential) {
            this.askPassword(`Supprimer la clé « ${credential.name} »`, "Supprimer", async (password) => {
                await AuthSpeApi.deleteWebAuthnCredential(credential.credentialGuid, password);
                this.successMessage = "Clé de sécurité supprimée.";
            });
        },

        // --- Recovery codes ---
        regenerateRecoveryCodes() {
            this.askPassword("Générer de nouveaux codes de secours", "Générer", async (password) => {
                this.showRecoveryCodes(await AuthSpeApi.regenerateRecoveryCodes(password));
            });
        },
        async copyRecoveryCodes() {
            try {
                await navigator.clipboard.writeText(this.recoveryCodes.join("\n"));
                this.copied = true;
            } catch {
                this.errorMessage = "Copie impossible : sélectionnez les codes et copiez-les à la main.";
            }
        },
        dismissRecoveryCodes() {
            this.recoveryCodes = null;
        },

        // --- Login ---
        changeLogin() {
            const login = this.newLogin;
            this.askPassword(`Changer votre login en « ${login.toLowerCase()} »`, "Changer", async (password) => {
                await AuthSpeApi.updateLogin(login, password);
                this.currentUser = await AuthSpeApi.me();
                this.newLogin = this.currentUser.login;
                this.successMessage = `Login changé. Connectez-vous désormais avec ${this.currentUser.login}`;
            });
        },

        // --- Password confirmation ---
        askPassword(title, confirmLabel, action) {
            this.errorMessage = "";
            this.successMessage = "";
            this.promptPassword = "";
            this.promptError = "";
            this.passwordPrompt = { title, confirmLabel, action };
            this.$nextTick(() => this.$refs.promptPassword && this.$refs.promptPassword.focus());
        },
        closePrompt() {
            this.passwordPrompt = null;
            this.promptPassword = "";
            this.promptError = "";
        },
        async submitPrompt() {
            this.promptError = "";
            this.isBusy = true;
            try {
                await this.passwordPrompt.action(this.promptPassword);
                this.closePrompt();
                await this.reload();
            } catch (error) {
                this.promptError = error.message;
            } finally {
                this.isBusy = false;
            }
        },

        formatDate(value) {
            return value ? new Date(value + (value.endsWith("Z") ? "" : "Z")).toLocaleDateString("fr-FR") : "jamais";
        },
        async logout() {
            await AuthSpeApi.logout();
        }
    }
}).mount("#app");
