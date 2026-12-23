using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Services;

namespace AuthSPE.Api.Auth;

/// <summary>
/// "dotnet run -- create-admin --email ... --first-name ... --last-name ... [--login ...]": creates the first
/// administrator (the user API being closed, nobody could do it otherwise), or grants admin rights
/// to the existing account named by --login (an email may belong to several accounts). The password is read from AUTHSPE_ADMIN_PASSWORD, or
/// from standard input, never from the command line (it would stay in the shell history).
/// </summary>
public static class AdminBootstrap
{
    public const string CommandName = "create-admin";

    public static async Task<int> RunAsync(IServiceProvider services, string[] args)
    {
        var email = ReadOption(args, "--email");
        var login = LoginName.Normalize(ReadOption(args, "--login"));
        if (string.IsNullOrWhiteSpace(email) && login.Length == 0)
        {
            Console.Error.WriteLine("""
                Nouvel administrateur : create-admin --email <email> --first-name <prénom> --last-name <nom> [--login <login>]
                Compte existant :       create-admin --login <login>
                """);
            return 1;
        }

        if (login.Length > 0 && LoginName.Check(login) is { } refusal)
        {
            Console.Error.WriteLine(refusal);
            return 1;
        }

        using var scope = services.CreateScope();
        var userRepository = scope.ServiceProvider.GetRequiredService<IUserRepository>();
        var userService = scope.ServiceProvider.GetRequiredService<IUserService>();

        var existing = login.Length > 0
            ? await userRepository.GetByLoginForAuthAsync(login, CancellationToken.None)
            : null;
        if (existing is not null)
        {
            await userRepository.SetAdminAsync(existing.UserGuid, true, CancellationToken.None);
            Console.WriteLine($"Droits d'administrateur accordés au compte existant {login} (mot de passe inchangé).");
            return 0;
        }

        if (string.IsNullOrWhiteSpace(email))
        {
            Console.Error.WriteLine($"Aucun compte n'a le login {login}. Pour le créer, ajoutez --email, --first-name et --last-name.");
            return 1;
        }

        // Never guess which account of a family was meant: it could be a child's.
        if (login.Length == 0
            && await userRepository.ListActiveByEmailAsync(email, CancellationToken.None) is { Count: > 0 } accounts)
        {
            Console.Error.WriteLine(
                $"Cet email est déjà utilisé par : {string.Join(", ", accounts.Select(a => a.Login))}. "
                + "Précisez --login : celui d'un compte existant pour lui donner les droits, ou un nouveau pour créer un autre compte.");
            return 1;
        }

        var firstName = ReadOption(args, "--first-name");
        var lastName = ReadOption(args, "--last-name");
        if (string.IsNullOrWhiteSpace(firstName) || string.IsNullOrWhiteSpace(lastName))
        {
            Console.Error.WriteLine("Nouveau compte : --first-name et --last-name sont obligatoires.");
            return 1;
        }

        var password = Environment.GetEnvironmentVariable("AUTHSPE_ADMIN_PASSWORD");
        if (string.IsNullOrEmpty(password))
        {
            Console.Write("Mot de passe : ");
            password = Console.ReadLine();
        }

        if (password is null || PasswordPolicy.Check(password) is not null)
        {
            Console.Error.WriteLine(PasswordPolicy.Check(password));
            return 1;
        }

        var created = await userService.CreateAsync(
            new CreateUserRequest(firstName, lastName, LicenceNumber: null, email, password, login),
            CancellationToken.None);
        await userRepository.SetAdminAsync(created.UserGuid, true, CancellationToken.None);

        Console.WriteLine($"Administrateur créé. Login : {created.Login}");
        return 0;
    }

    private static string? ReadOption(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }
}
