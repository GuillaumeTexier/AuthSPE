Vue.createApp({
    data() {
        return {
            users: [],
            search: "",
            errorMessage: "",
            infoMessage: "",
            form: this.emptyForm(),
            editingGuid: null,
            currentUser: null
        };
    },
    async mounted() {
        try {
            this.currentUser = await AuthSpeApi.me();
        } catch (error) {
            this.errorMessage = error.message;
            return;
        }
        await this.reload();
    },
    methods: {
        emptyForm() {
            return { firstName: "", lastName: "", licenceNumber: "", login: "", email: "", password: "", isActive: true };
        },
        async reload() {
            this.infoMessage = "";
            this.errorMessage = "";
            try {
                this.users = await AuthSpeApi.searchUsers(this.search ? { search: this.search } : {});
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        startEdit(user) {
            this.editingGuid = user.userGuid;
            this.form = {
                firstName: user.firstName,
                lastName: user.lastName,
                licenceNumber: user.licenceNumber || "",
                login: user.login,
                email: user.email,
                password: "",
                isActive: user.isActive
            };
        },
        isEditingSelf() {
            return Boolean(this.currentUser && this.editingGuid === this.currentUser.userGuid);
        },
        cancelEdit() {
            this.editingGuid = null;
            this.form = this.emptyForm();
        },
        async submitForm() {
            this.errorMessage = "";
            let created = null;
            try {
                if (this.editingGuid) {
                    await AuthSpeApi.updateUser(this.editingGuid, {
                        firstName: this.form.firstName,
                        lastName: this.form.lastName,
                        licenceNumber: this.form.licenceNumber || null,
                        login: this.form.login || null,
                        email: this.form.email,
                        isActive: this.form.isActive
                    });
                } else {
                    created = await AuthSpeApi.createUser({
                        firstName: this.form.firstName,
                        lastName: this.form.lastName,
                        licenceNumber: this.form.licenceNumber || null,
                        login: this.form.login || null,
                        email: this.form.email,
                        password: this.form.password
                    });
                }
                const { firstName, lastName } = this.form;
                this.cancelEdit();
                await this.reload();
                if (created) {
                    this.infoMessage = `${firstName} ${lastName} se connecte avec le login ${created.login}`;
                }
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        async toggleAdmin(user, event) {
            const isAdmin = event.target.checked;
            const question = isAdmin
                ? `Donner les droits d'administrateur à ${user.firstName} ${user.lastName} ?`
                : `Retirer les droits d'administrateur à ${user.firstName} ${user.lastName} ?`;
            if (!window.confirm(question)) {
                event.target.checked = !isAdmin;
                return;
            }
            this.errorMessage = "";
            try {
                await AuthSpeApi.setUserAdmin(user.userGuid, isAdmin);
                await this.reload();
            } catch (error) {
                event.target.checked = !isAdmin;
                this.errorMessage = error.message;
            }
        },
        async logout() {
            await AuthSpeApi.logout();
        },
        async sendResetLink(user) {
            if (!window.confirm(`Envoyer à ${user.email} un lien pour choisir un nouveau mot de passe du compte ${user.login} ?`)) {
                return;
            }
            this.errorMessage = "";
            this.infoMessage = "";
            try {
                await AuthSpeApi.sendPasswordResetLink(user.userGuid);
                this.infoMessage = `Le lien de réinitialisation est en cours d'envoi à ${user.email}.`;
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        async resetMfa(user) {
            const question = `Réinitialiser la vérification en deux étapes de ${user.firstName} ${user.lastName} ?\n\n`
                + "Son application d'authentification, ses clés de sécurité et ses codes de secours seront supprimés : "
                + "son mot de passe suffira de nouveau pour se connecter.";
            if (!window.confirm(question)) {
                return;
            }
            this.errorMessage = "";
            try {
                await AuthSpeApi.resetUserMfa(user.userGuid);
                await this.reload();
            } catch (error) {
                this.errorMessage = error.message;
            }
        },
        async removeUser(user) {
            if (!window.confirm(`Désactiver ${user.firstName} ${user.lastName} ?`)) {
                return;
            }
            this.errorMessage = "";
            try {
                await AuthSpeApi.deleteUser(user.userGuid);
                await this.reload();
            } catch (error) {
                this.errorMessage = error.message;
            }
        }
    }
}).mount("#app");
