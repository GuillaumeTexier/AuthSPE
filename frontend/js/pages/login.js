Vue.createApp({
    data() {
        return {
            email: "",
            password: "",
            rememberMe: false,
            // Set by /oauth/logout when no application return address applies.
            loggedOut: new URLSearchParams(window.location.search).has("loggedOut"),
            errorMessage: "",
            connectedUser: null,
            isSubmitting: false
        };
    },
    methods: {
        async submitLogin() {
            this.errorMessage = "";
            this.loggedOut = false;
            this.isSubmitting = true;
            try {
                // The server validates returnUrl (local paths only) and sends it back as redirectUrl.
                const returnUrl = new URLSearchParams(window.location.search).get("returnUrl");
                const user = await AuthSpeApi.login(this.email, this.password, returnUrl, this.rememberMe);

                if (user.redirectUrl) {
                    window.location.assign(user.redirectUrl);
                } else if (user.isAdmin) {
                    window.location.assign("/pages/users.html");
                } else {
                    this.connectedUser = user;
                    this.password = "";
                }
            } catch (error) {
                this.errorMessage = error.message.startsWith("Trop de tentatives")
                    ? error.message
                    : "Email ou mot de passe incorrect.";
            } finally {
                this.isSubmitting = false;
            }
        },
        async logout() {
            await AuthSpeApi.logout();
        }
    }
}).mount("#app");
