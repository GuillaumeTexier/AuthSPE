Vue.createApp({
    data() {
        return {
            identifier: "",
            sent: false,
            errorMessage: "",
            isSubmitting: false
        };
    },
    computed: {
        loginUrl() {
            // Kept so that someone who remembers their password still gets back to the application.
            const returnUrl = new URLSearchParams(window.location.search).get("returnUrl");
            return "./login.html" + (returnUrl ? `?returnUrl=${encodeURIComponent(returnUrl)}` : "");
        }
    },
    methods: {
        async submit() {
            this.errorMessage = "";
            this.isSubmitting = true;
            try {
                await AuthSpeApi.forgotPassword(this.identifier);
                this.sent = true;
            } catch (error) {
                this.errorMessage = error.message;
            } finally {
                this.isSubmitting = false;
            }
        }
    }
}).mount("#app");
