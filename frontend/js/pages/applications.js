Vue.createApp({
    data() {
        return {
            applications: [],
            search: "",
            errorMessage: "",
            form: this.emptyForm(),
            editingGuid: null,
            lastGeneratedSecret: null,
            // Webhook history of the application being edited.
            deliveries: [],
            deliveriesLoading: false,
            webhookMessage: ""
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
            this.deliveries = [];
            this.webhookMessage = "";
            if (application.webhookUrl) {
                this.loadDeliveries();
            }
        },
        cancelEdit() {
            this.editingGuid = null;
            this.form = this.emptyForm();
            this.deliveries = [];
            this.webhookMessage = "";
        },
        async loadDeliveries() {
            const applicationGuid = this.editingGuid;
            this.deliveriesLoading = true;
            try {
                const deliveries = await AuthSpeApi.webhookDeliveries(applicationGuid);
                if (this.editingGuid === applicationGuid) {
                    this.deliveries = deliveries;
                }
            } catch (error) {
                this.errorMessage = error.message;
            } finally {
                this.deliveriesLoading = false;
            }
        },
        async sendWebhookTest() {
            this.webhookMessage = "";
            this.errorMessage = "";
            try {
                await AuthSpeApi.sendWebhookTest(this.editingGuid);
                this.webhookMessage = "Notification de test envoyée.";
                // The dispatcher sends it within a second or two.
                setTimeout(() => this.loadDeliveries(), 1500);
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        eventLabel(eventType) {
            return { "user-created": "Utilisateur créé", "user-updated": "Utilisateur modifié", test: "Test" }[eventType] || eventType;
        },
        statusLabel(delivery) {
            if (delivery.status === "delivered") {
                return "Envoyé";
            }
            if (delivery.status === "abandoned") {
                return "Abandonné";
            }
            return delivery.attemptCount > 0 ? "Nouvel essai prévu" : "En attente";
        },
        statusClass(delivery) {
            return {
                delivered: "bg-green-100 text-green-800",
                abandoned: "bg-red-100 text-club-red",
                pending: "bg-amber-100 text-amber-800"
            }[delivery.status];
        },
        formatDate(value) {
            return value ? new Date(value).toLocaleString("fr-FR") : "";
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
