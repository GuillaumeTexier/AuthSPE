using System.Text.Json;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.OpenApi;
using Microsoft.AspNetCore.Http;
using Scalar.AspNetCore;

namespace AuthSPE.Api.Tests;

public sealed class ApiReferenceTests
{
    // Same options as the API's JSON output (camelCase policy).
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Fact]
    public void OAuthAnswers_KeepTheirRfcFieldNames_DespiteTheCamelCasePolicy()
    {
        var token = JsonSerializer.Serialize(new OAuthTokenResponse("jwt", "Bearer", 900), WebJson);
        var error = JsonSerializer.Serialize(new OAuthErrorResponse("invalid_grant", "Expired."), WebJson);
        var userInfo = JsonSerializer.Serialize(
            new UserInfoResponse(Guid.Empty, "jean.dupont", "a@b.fr", "Jean", "Dupont", null), WebJson);

        Assert.Equal("""{"access_token":"jwt","token_type":"Bearer","expires_in":900}""", token);
        Assert.Equal("""{"error":"invalid_grant","error_description":"Expired."}""", error);
        Assert.Equal(
            """{"sub":"00000000-0000-0000-0000-000000000000","preferred_username":"jean.dupont","email":"a@b.fr","given_name":"Jean","family_name":"Dupont","licence":null}""",
            userInfo);
    }

    [Fact]
    public void ContentSecurityPolicy_IsOnlyRelaxedForTheScalarPage_AndThroughItsNonce()
    {
        var page = new DefaultHttpContext();
        Assert.Null(ApiReferenceExtensions.ContentSecurityPolicyFor(page));

        var scalar = new DefaultHttpContext();
        scalar.Items[ScalarOptions.NonceHttpContextItemKey] = "abc123";
        var policy = ApiReferenceExtensions.ContentSecurityPolicyFor(scalar);

        Assert.NotNull(policy);
        Assert.Contains("script-src 'self' 'nonce-abc123';", policy);
        Assert.Contains("frame-ancestors 'none'", policy);
        Assert.DoesNotContain("'unsafe-eval'", policy);
    }
}
