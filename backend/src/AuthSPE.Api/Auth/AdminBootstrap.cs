using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Services;

namespace AuthSPE.Api.Auth;

/// <summary>
/// "dotnet run -- create-admin --email ... --first-name ... --last-name ...": creates the first
/// administrator (the user API being closed, nobody could do it otherwise), or grants admin rights
/// to an existing account with that email. The password is read from AUTHSPE_ADMIN_PASSWORD, or
/// from standard input, never from the command line (it would stay in the shell history).
/// </summary>
public static class AdminBootstrap
{
    public const string CommandName = "create-admin";

    public static async Task<int> RunAsync(IServiceProvider services, string[] args)
    {
        var email = ReadOption(args, "--email");
        if (string.IsNullOrWhiteSpace(email))
        {
            Console.Error.WriteLine("Usage: create-admin --email <email> [--first-name <prénom>] [--last-name <nom>]");
            return 1;
        }

        using var scope = services.CreateScope();
        var userRepository = scope.ServiceProvider.GetRequiredService<IUserRepository>();
        var userService = scope.ServiceProvider.GetRequiredService<IUserService>();

        var existing = await userRepository.GetByEmailForAuthAsync(email, CancellationToken.None);
        if (existing is not null)
        {
            await userRepository.SetAdminAsync(existing.UserGuid, true, CancellationToken.None);
            Console.WriteLine($"Droits d'administrateur accordés au compte existant {email} (mot de passe inchangé).");
            return 0;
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

        if (string.IsNullOrEmpty(password) || password.Length < 12)
        {
            Console.Error.WriteLine("Le mot de passe doit contenir au moins 12 caractères.");
            return 1;
        }

        var created = await userService.CreateAsync(
            new CreateUserRequest(firstName, lastName, LicenceNumber: null, email, password),
            CancellationToken.None);
        await userRepository.SetAdminAsync(created.UserGuid, true, CancellationToken.None);

        Console.WriteLine($"Administrateur {email} créé.");
        return 0;
    }

    private static string? ReadOption(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }
}
