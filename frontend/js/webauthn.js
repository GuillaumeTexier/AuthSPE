// WebAuthn glue between the JSON exchanged with the AuthSPE API (binary fields in base64url, as
// produced by Fido2NetLib) and the browser API (ArrayBuffers). Written by hand rather than with
// PublicKeyCredential.parseCreationOptionsFromJSON, which older browsers lack.
const AuthSpeWebAuthn = (() => {
    function toBuffer(base64url) {
        const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
        const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
        return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)).buffer;
    }

    function toBase64Url(buffer) {
        let binary = "";
        for (const byte of new Uint8Array(buffer)) {
            binary += String.fromCharCode(byte);
        }
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function descriptors(list) {
        return (list || []).map((descriptor) => ({ ...descriptor, id: toBuffer(descriptor.id) }));
    }

    // Drops null members: browsers reject e.g. "authenticatorAttachment: null".
    function withoutNulls(object) {
        return Object.fromEntries(Object.entries(object).filter(([, value]) => value !== null && value !== undefined));
    }

    function describeError(error) {
        if (error && error.name === "NotAllowedError") {
            return "Opération annulée ou délai dépassé.";
        }
        if (error && error.name === "InvalidStateError") {
            return "Cette clé est déjà enregistrée sur votre compte.";
        }
        return "La clé de sécurité n'a pas répondu. Réessayez.";
    }

    return {
        isSupported() {
            return Boolean(window.PublicKeyCredential && navigator.credentials);
        },

        describeError,

        /** Registration: creation options from the server → attestation to send back. */
        async create(options) {
            const publicKey = withoutNulls({
                ...options,
                challenge: toBuffer(options.challenge),
                user: { ...options.user, id: toBuffer(options.user.id) },
                excludeCredentials: descriptors(options.excludeCredentials),
                authenticatorSelection: options.authenticatorSelection ? withoutNulls(options.authenticatorSelection) : undefined,
                extensions: undefined
            });

            const credential = await navigator.credentials.create({ publicKey });
            return {
                id: credential.id,
                rawId: toBase64Url(credential.rawId),
                type: credential.type,
                response: {
                    attestationObject: toBase64Url(credential.response.attestationObject),
                    clientDataJSON: toBase64Url(credential.response.clientDataJSON),
                    transports: credential.response.getTransports ? credential.response.getTransports() : []
                },
                clientExtensionResults: credential.getClientExtensionResults()
            };
        },

        /** Login: assertion options from the server → assertion to send back. */
        async get(options) {
            const publicKey = withoutNulls({
                ...options,
                challenge: toBuffer(options.challenge),
                allowCredentials: descriptors(options.allowCredentials),
                extensions: undefined
            });

            const credential = await navigator.credentials.get({ publicKey });
            return {
                id: credential.id,
                rawId: toBase64Url(credential.rawId),
                type: credential.type,
                response: {
                    authenticatorData: toBase64Url(credential.response.authenticatorData),
                    clientDataJSON: toBase64Url(credential.response.clientDataJSON),
                    signature: toBase64Url(credential.response.signature),
                    userHandle: credential.response.userHandle ? toBase64Url(credential.response.userHandle) : null
                },
                clientExtensionResults: credential.getClientExtensionResults()
            };
        }
    };
})();
