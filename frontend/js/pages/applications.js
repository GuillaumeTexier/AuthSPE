Vue.createApp({
    data() {
        return {
            applications: [],
            search: "",
            errorMessage: "",
            form: this.emptyForm(),
            editingGuid: null,
            lastGeneratedSecret: null
        };
    },
    async mounted() {
        await this.reload();
    },
    methods: {
        emptyForm() {
            return { name: "", url: "", clientId: "", webhookUrl: "", redirectUrisText: "", allowUserApi: false, isActive: true };
        },
        async reload() {
            this.errorMessage = "";
            try {
                this.applications = await AuthSpeApi.searchApplications(this.search ? { search: this.search } : {});
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        startEdit(application) {
            this.editingGuid = application.applicationGuid;
            this.lastGeneratedSecret = null;
            this.form = {
                name: application.name,
                url: application.url,
                clientId: application.clientId,
                webhookUrl: application.webhookUrl || "",
                redirectUrisText: (application.redirectUris || []).join("\n"),
                allowUserApi: application.allowUserApi,
                isActive: application.isActive
            };
        },
        cancelEdit() {
            this.editingGuid = null;
            this.form = this.emptyForm();
        },
        async submitForm() {
            this.errorMessage = "";
            try {
                if (this.editingGuid) {
                    await AuthSpeApi.updateApplication(this.editingGuid, {
                        name: this.form.name,
                        url: this.form.url,
                        webhookUrl: this.form.webhookUrl || null,
                        isActive: this.form.isActive,
                        allowUserApi: this.form.allowUserApi
                    });
                    this.cancelEdit();
                } else {
                    const redirectUris = this.form.redirectUrisText
                        .split("\n")
                        .map((line) => line.trim())
                        .filter(Boolean);

                    const response = await AuthSpeApi.createApplication({
                        name: this.form.name,
                        url: this.form.url,
                        clientId: this.form.clientId,
                        webhookUrl: this.form.webhookUrl || null,
                        redirectUris,
                        allowUserApi: this.form.allowUserApi
                    });

                    this.lastGeneratedSecret = response.clientSecret;
                    this.form = this.emptyForm();
                }
                await this.reload();
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        async logout() {
            await AuthSpeApi.logout();
        },
        async removeApplication(application) {
            if (!window.confirm(`Désactiver l'application ${application.name} ?`)) {
                return;
            }
            this.errorMessage = "";
            try {
                await AuthSpeApi.deleteApplication(application.applicationGuid);
                await this.reload();
            } catch (error) {
                this.errorMessage = error.message;
            }
        }
    }
}).mount("#app");
