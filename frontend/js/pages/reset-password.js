Vue.createApp({
    data() {
        return {
            token: "",
            password: "",
            confirmation: "",
            errorMessage: "",
            isSubmitting: false
        };
    },
    created() {
        this.readToken();
        // Another link of the same kind opened in this tab only changes the fragment.
        window.addEventListener("hashchange", () => this.readToken());
    },
    methods: {
        // The token comes in the fragment, never sent to the server by the browser, and is removed
        // from the address bar and the history at once.
        readToken() {
            const token = new URLSearchParams(window.location.hash.slice(1)).get("token");
            if (token) {
                this.token = token;
                this.errorMessage = "";
                window.history.replaceState(null, "", window.location.pathname);
            }
        },
        async submit() {
            this.errorMessage = "";
            if (this.password !== this.confirmation) {
                this.errorMessage = "Les deux mots de passe sont différents.";
                return;
            }
            this.isSubmitting = true;
            try {
                await AuthSpeApi.resetPassword(this.token, this.password);
                window.location.replace("./login.html?passwordReset");
            } catch (error) {
                this.errorMessage = error.message;
            } finally {
                this.isSubmitting = false;
            }
        }
    }
}).mount("#app");
