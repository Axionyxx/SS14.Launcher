using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Serilog;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Attestation;

namespace SS14.Launcher.Api;

/// <summary>
/// Talks to <c>/api/attest</c> on auth. Everything applies to whatever session the token belongs to.
/// </summary>
public sealed class AttestApi
{
    private readonly HttpClient _http;

    public AttestApi(HttpClient http)
    {
        _http = http;
    }

    public sealed record EnrollChallenge(string AttemptId, byte[] CredentialBlob);

    public sealed record AttestChallenge(string AttemptId, byte[] Nonce);

    public Task<EnrollChallenge> EnrollStartAsync(
        string token,
        string platform,
        byte[] ekPub,
        IEnumerable<byte[]> ekCerts,
        byte[] aikBinding,
        CancellationToken cancel)
    {
        return Send(token, "enroll/start", new EnrollStartRequest(
            platform,
            Convert.ToBase64String(ekPub),
            ekCerts.Select(Convert.ToBase64String).ToArray(),
            Convert.ToBase64String(aikBinding)), (EnrollStartResponse r) =>
            Task.FromResult(new EnrollChallenge(r.AttemptId, Convert.FromBase64String(r.CredentialBlob))), cancel);
    }

    /// <returns>When the session's attestation expires.</returns>
    public Task<DateTimeOffset> EnrollFinishAsync(string token, string attemptId, byte[] secret, CancellationToken cancel)
    {
        return Send(token, "enroll/finish", new EnrollFinishRequest(attemptId, Convert.ToBase64String(secret)),
            (AttestedResponse r) => Task.FromResult(r.ExpiresAt), cancel);
    }

    /// <returns>Null if the server doesn't know this AIK.</returns>
    public async Task<AttestChallenge?> AttestStartAsync(string token, byte[] aikName, CancellationToken cancel)
    {
        try
        {
            return await Send(token, "start", new AttestStartRequest(Convert.ToBase64String(aikName)),
                (AttestStartResponse r) => Task.FromResult(new AttestChallenge(r.AttemptId, Convert.FromBase64String(r.Nonce))),
                cancel);
        }
        catch (AttestApiException e) when (e.ServerError == "aik_unknown")
        {
            return null;
        }
    }

    /// <returns>When the session's attestation expires.</returns>
    public Task<DateTimeOffset> AttestFinishAsync(string token, string attemptId, QuoteEvidence quote, CancellationToken cancel)
    {
        var request = new AttestFinishRequest(
            attemptId,
            Base64(quote.Claim),
            Base64(quote.Quote),
            Base64(quote.Signature));

        return Send(token, "finish", request, (AttestedResponse r) => Task.FromResult(r.ExpiresAt), cancel);

        static string? Base64(byte[]? data) => data == null ? null : Convert.ToBase64String(data);
    }

    /// <returns>Null if the session isn't attested.</returns>
    public async Task<DateTimeOffset?> StatusAsync(string token, CancellationToken cancel)
    {
        var url = ConfigConstants.AuthUrl + "api/attest/status";
        return await Run(() => url.SendAsync(_http, u =>
            {
                var msg = new HttpRequestMessage(HttpMethod.Get, u);
                msg.Headers.Authorization = new AuthenticationHeaderValue("SS14Auth", token);
                return msg;
            }, cancel),
            (StatusResponse r) => Task.FromResult(r.Attested ? r.ExpiresAt : null));
    }

    private Task<TResult> Send<TRequest, TResponse, TResult>(
        string token,
        string path,
        TRequest request,
        Func<TResponse, Task<TResult>> convert,
        CancellationToken cancel) where TResponse : notnull
    {
        var url = ConfigConstants.AuthUrl + $"api/attest/{path}";
        return Run(() => url.SendAsync(_http, u =>
            {
                var msg = new HttpRequestMessage(HttpMethod.Post, u) { Content = JsonContent.Create(request) };
                msg.Headers.Authorization = new AuthenticationHeaderValue("SS14Auth", token);
                return msg;
            }, cancel),
            convert);
    }

    private static async Task<TResult> Run<TResponse, TResult>(
        Func<Task<HttpResponseMessage>> send,
        Func<TResponse, Task<TResult>> convert) where TResponse : notnull
    {
        HttpResponseMessage resp;
        try
        {
            resp = await send();
        }
        catch (Exception e) when (e is HttpRequestException or AggregateException)
        {
            HttpSelfTest.StartSelfTest();
            throw new AttestApiException(
                $"Connection error: {e.Message}",
                ErrorClassifier.ClassifyPrecisely(e) ?? ErrorCodes.AttConnect,
                inner: e);
        }

        using (resp)
        {
            try
            {
                if (resp.IsSuccessStatusCode)
                    return await convert(await resp.Content.AsJson<TResponse>());

                var error = await ReadError(resp);
                if (resp.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    throw new AttestApiException("Rate limited", ErrorCodes.AttRateLimited, error)
                    {
                        RetryAfter = resp.Headers.RetryAfter?.Delta,
                    };
                }

                // Older servers don't have the endpoint at all.
                if (resp.StatusCode == HttpStatusCode.NotFound && error is null or "disabled")
                    throw new AttestApiException("Attestation is disabled on the server", ErrorCodes.AttRejected, "disabled");

                if (error == null)
                {
                    Log.Error("Attestation server returned unexpected HTTP status code: {StatusCode}", resp.StatusCode);
                    throw new AttestApiException($"Unexpected status {(int)resp.StatusCode}", ErrorCodes.AttBadStatus);
                }

                throw new AttestApiException($"Server rejected: {error}", CodeFor(error), error);
            }
            catch (Exception e) when (e is JsonException or FormatException)
            {
                throw new AttestApiException("Invalid response", ErrorCodes.AttBadResponse, inner: e);
            }
        }
    }

    private static async Task<string?> ReadError(HttpResponseMessage resp)
    {
        try
        {
            return (await resp.Content.AsJson<ErrorResponse>()).Error;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static ErrorCode CodeFor(string error)
    {
        return error switch
        {
            "ek_untrusted" => ErrorCodes.AttEkUntrusted,
            "aik_invalid" => ErrorCodes.AttAikInvalid,
            "activation_failed" => ErrorCodes.AttActivationFailed,
            "quote_invalid" => ErrorCodes.AttQuoteInvalid,
            "attempt_expired" => ErrorCodes.AttAttemptExpired,
            _ => ErrorCodes.AttRejected,
        };
    }

    private sealed record EnrollStartRequest(string Platform, string EkPub, string[] EkCerts, string AikBinding);

    private sealed record EnrollStartResponse(string AttemptId, string CredentialBlob);

    private sealed record EnrollFinishRequest(string AttemptId, string Secret);

    private sealed record AttestStartRequest(string AikName);

    private sealed record AttestStartResponse(string AttemptId, string Nonce);

    /// <summary>Windows sends <see cref="Claim"/>, Linux <see cref="Quote"/> and <see cref="Signature"/>.</summary>
    private sealed record AttestFinishRequest(string AttemptId, string? Claim, string? Quote, string? Signature);

    private sealed record AttestedResponse(DateTimeOffset ExpiresAt);

    private sealed record StatusResponse(bool Attested, DateTimeOffset? ExpiresAt);

    private sealed record ErrorResponse(string? Error);
}

public sealed class AttestApiException(string message, ErrorCode code, string? serverError = null, Exception? inner = null)
    : Exception(message, inner), IErrorCoded
{
    public ErrorCode Code { get; } = code;

    /// <summary>Like <c>ek_untrusted</c>.</summary>
    public string? ServerError { get; } = serverError;

    public TimeSpan? RetryAfter { get; init; }

    public bool IsDisabled => ServerError == "disabled";
}
