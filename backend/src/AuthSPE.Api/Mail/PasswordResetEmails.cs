using System.Net;

namespace AuthSPE.Api.Mail;

/// <summary>French text of the "forgotten password" emails, in plain text and HTML.</summary>
public static class PasswordResetEmails
{
    /// <summary>
    /// The token travels in the fragment (#), which browsers never send: it stays out of the logs of
    /// the server and of any proxy.
    /// </summary>
    public static string ResetUrl(string issuer, string token) =>
        $"{issuer.TrimEnd('/')}/pages/reset-password.html#token={token}";

    public static MailContent ResetLink(string toAddress, string firstName, string resetUrl, int lifetimeMinutes) => new(
        toAddress,
        "Réinitialiser votre mot de passe",
        $"""
        Bonjour {firstName},

        Une réinitialisation du mot de passe de votre compte Stade Poitevin Escrime a été demandée.
        Pour choisir un nouveau mot de passe, ouvrez ce lien :

        {resetUrl}

        Il est valable {lifetimeMinutes} minutes et ne sert qu'une fois.

        Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : votre mot de passe reste inchangé.

        Stade Poitevin Escrime
        """,
        Html($"""
        <p>Bonjour {WebUtility.HtmlEncode(firstName)},</p>
        <p>Une réinitialisation du mot de passe de votre compte Stade Poitevin Escrime a été demandée.</p>
        <p><a href="{WebUtility.HtmlEncode(resetUrl)}" style="display:inline-block;padding:10px 18px;background:#0b1f3a;color:#ffffff;text-decoration:none;border-radius:6px">Choisir un nouveau mot de passe</a></p>
        <p>Si le bouton ne fonctionne pas, copiez cette adresse dans votre navigateur :<br>{WebUtility.HtmlEncode(resetUrl)}</p>
        <p>Ce lien est valable {lifetimeMinutes} minutes et ne sert qu'une fois.</p>
        <p>Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : votre mot de passe reste inchangé.</p>
        """));

    public static MailContent PasswordChanged(string toAddress, string firstName) => new(
        toAddress,
        "Votre mot de passe a été modifié",
        $"""
        Bonjour {firstName},

        Le mot de passe de votre compte Stade Poitevin Escrime vient d'être modifié. Toutes vos sessions ont été fermées.

        Si vous n'êtes pas à l'origine de ce changement, prévenez le club sans attendre et changez le mot de passe de votre messagerie.

        Stade Poitevin Escrime
        """,
        Html($"""
        <p>Bonjour {WebUtility.HtmlEncode(firstName)},</p>
        <p>Le mot de passe de votre compte Stade Poitevin Escrime vient d'être modifié. Toutes vos sessions ont été fermées.</p>
        <p>Si vous n'êtes pas à l'origine de ce changement, prévenez le club sans attendre et changez le mot de passe de votre messagerie.</p>
        """));

    private static string Html(string content) =>
        $"""
        <!DOCTYPE html>
        <html lang="fr">
        <body style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#1f2937">
        {content}
        <p>Stade Poitevin Escrime</p>
        </body>
        </html>
        """;
}
