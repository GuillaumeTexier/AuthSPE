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

    /// <summary>One account, or all those sharing the address: each has its login and its own link.</summary>
    public static MailContent ResetLinks(string toAddress, IReadOnlyList<AccountResetLink> links, int lifetimeMinutes)
    {
        if (links.Count == 1)
        {
            var link = links[0];
            return new MailContent(
                toAddress,
                "Réinitialiser votre mot de passe",
                $"""
                Bonjour {link.FirstName},

                Une réinitialisation du mot de passe de votre compte Stade Poitevin Escrime a été demandée.

                Votre login : {link.Login}

                Pour choisir un nouveau mot de passe, ouvrez ce lien :

                {link.Url}

                Il est valable {lifetimeMinutes} minutes et ne sert qu'une fois.

                Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : votre mot de passe reste inchangé.

                Stade Poitevin Escrime
                """,
                Html($"""
                <p>Bonjour {WebUtility.HtmlEncode(link.FirstName)},</p>
                <p>Une réinitialisation du mot de passe de votre compte Stade Poitevin Escrime a été demandée.</p>
                {HtmlLink(link)}
                <p>Ce lien est valable {lifetimeMinutes} minutes et ne sert qu'une fois.</p>
                <p>Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : votre mot de passe reste inchangé.</p>
                """));
        }

        var textLinks = string.Join("\n\n", links.Select(l => $"{l.FirstName} (login : {l.Login})\n{l.Url}"));
        var htmlLinks = string.Join("\n", links.Select(l =>
            $"<h2 style=\"font-size:16px;margin:24px 0 0\">{WebUtility.HtmlEncode(l.FirstName)}</h2>\n{HtmlLink(l)}"));
        return new MailContent(
            toAddress,
            "Réinitialiser un mot de passe",
            $"""
            Bonjour,

            Une réinitialisation de mot de passe a été demandée. Plusieurs comptes Stade Poitevin Escrime utilisent cette adresse : ouvrez le lien de celui dont vous voulez changer le mot de passe.

            {textLinks}

            Ces liens sont valables {lifetimeMinutes} minutes et ne servent qu'une fois. Les comptes dont vous n'ouvrez pas le lien ne changent pas.

            Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : aucun mot de passe n'est modifié.

            Stade Poitevin Escrime
            """,
            Html($"""
            <p>Bonjour,</p>
            <p>Une réinitialisation de mot de passe a été demandée. Plusieurs comptes Stade Poitevin Escrime utilisent cette adresse : ouvrez le lien de celui dont vous voulez changer le mot de passe.</p>
            {htmlLinks}
            <p>Ces liens sont valables {lifetimeMinutes} minutes et ne servent qu'une fois. Les comptes dont vous n'ouvrez pas le lien ne changent pas.</p>
            <p>Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : aucun mot de passe n'est modifié.</p>
            """));
    }

    public static MailContent PasswordChanged(string toAddress, string firstName, string login) => new(
        toAddress,
        "Votre mot de passe a été modifié",
        $"""
        Bonjour {firstName},

        Le mot de passe de votre compte Stade Poitevin Escrime (login : {login}) vient d'être modifié. Toutes vos sessions ont été fermées.

        Si vous n'êtes pas à l'origine de ce changement, prévenez le club sans attendre et changez le mot de passe de votre messagerie.

        Stade Poitevin Escrime
        """,
        Html($"""
        <p>Bonjour {WebUtility.HtmlEncode(firstName)},</p>
        <p>Le mot de passe de votre compte Stade Poitevin Escrime (login : {WebUtility.HtmlEncode(login)}) vient d'être modifié. Toutes vos sessions ont été fermées.</p>
        <p>Si vous n'êtes pas à l'origine de ce changement, prévenez le club sans attendre et changez le mot de passe de votre messagerie.</p>
        """));

    private static string HtmlLink(AccountResetLink link) =>
        $"""
        <p>Login : <strong>{WebUtility.HtmlEncode(link.Login)}</strong></p>
        <p><a href="{WebUtility.HtmlEncode(link.Url)}" style="display:inline-block;padding:10px 18px;background:#0b1f3a;color:#ffffff;text-decoration:none;border-radius:6px">Choisir un nouveau mot de passe</a></p>
        <p>Si le bouton ne fonctionne pas, copiez cette adresse dans votre navigateur :<br>{WebUtility.HtmlEncode(link.Url)}</p>
        """;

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

/// <summary>Reset link of one account.</summary>
public sealed record AccountResetLink(string FirstName, string Login, string Url);
