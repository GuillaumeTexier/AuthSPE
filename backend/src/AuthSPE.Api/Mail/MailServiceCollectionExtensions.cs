namespace AuthSPE.Api.Mail;

public static class MailServiceCollectionExtensions
{
    public static IServiceCollection AddAuthSpeMail(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<MailOptions>()
            .Bind(configuration.GetSection(MailOptions.SectionName))
            .Validate(o => o.IsValid(), "Mail: with a Host, a valid FromAddress and Port are required; a UserName requires a Password and TLS (Security other than None).")
            .ValidateOnStart();

        services.AddSingleton<IMailSender, SmtpMailSender>();
        return services;
    }
}
