using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia.Threading;
using Serilog;
using Splat;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Attestation;
using SS14.Launcher.Models.Logins;
using SS14.Launcher.Utility;

namespace SS14.Launcher.ViewModels.MainWindowTabs;

/// <summary>
/// Buttons for poking at device attestation.
/// </summary>
public sealed class AttestationDevViewModel : ViewModelBase
{
    private readonly StringBuilder _log = new();
    private readonly DeviceAttestationManager? _manager;

    private bool _busy;

    // XAML designer wants this
    public AttestationDevViewModel() : this(null)
    {
    }

    public AttestationDevViewModel(DeviceAttestationManager? manager)
    {
        _manager = manager;
        if (_manager != null)
        {
            // We both live as long as the main window, no need to unsubscribe.
            _manager.StatusChanged += () =>
            {
                OnPropertyChanged(nameof(BackgroundState));
                OnPropertyChanged(nameof(BackgroundDetails));
            };
        }
    }

    public string BackgroundState => _manager?.State.ToString() ?? "No manager";

    public string BackgroundDetails
    {
        get
        {
            if (_manager is not { } m)
                return "";

            var sb = new StringBuilder();
            sb.AppendLine($"Consent: {m.Consent}");
            sb.AppendLine($"Expires: {(m.ExpiresAt is { } exp ? exp.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "-")}");
            sb.AppendLine($"Error code: {m.LastCode?.ToString() ?? "-"}");
            sb.AppendLine($"Unavailable because: {m.UnsupportedReason?.ToString() ?? "-"}");
            sb.AppendLine($"Enrollment popup pending: {m.ShouldPromptForEnrollment}");
            sb.Append($"Last run: {(m.LastRunAt is { } at ? at.ToString("HH:mm:ss") : "-")}");
            if (m.LastSummary != null)
                sb.Append($", {m.LastSummary}");

            return sb.ToString();
        }
    }

    /// <summary>
    /// Same check as on startup, popup and all.
    /// </summary>
    public void Recheck()
    {
        _manager?.Check(force: true);
    }

    public string LogText => _log.ToString();

    public string Status
    {
        get;
        private set => SetProperty(ref field, value);
    } = "";

    public bool Busy
    {
        get => _busy;
        private set
        {
            if (SetProperty(ref _busy, value))
                OnPropertyChanged(nameof(NotBusy));
        }
    }

    public bool NotBusy => !_busy;

    public async void GenerateInitialKey()
    {
        await RunBusy(run => run.EnrollAsync());
    }

    public async void AttestDevice()
    {
        await RunBusy(run => run.AttestAsync());
    }

    /// <summary>
    /// Enroll and attest end to end, with the server's checks done locally. No login or server needed.
    /// </summary>
    public async void SelfTest()
    {
        await RunBusy(run => run.SelfTestAsync());
    }

    public async void ReadEk()
    {
        await RunBusy(run => run.ReadEkAsync());
    }

    public async void DeleteAik()
    {
        await RunBusy(run => run.DeleteAikAsync());
    }

    /// <summary>
    /// Brings the popup back. Delete the AIK too if you want to go through enrolling again.
    /// </summary>
    public void ResetConsent()
    {
        if (_manager == null)
            return;

        _manager.ResetConsent();
        AppendLog("=== Consent reset to Unasked.");
    }

    /// <summary>
    /// Pretends to be a client and a game server shaking hands, then prints what the server would see.
    /// </summary>
    public async void FakeHandshake()
    {
        if (Busy)
            return;

        Busy = true;
        try
        {
            AppendLog($"=== Fake server handshake, {DateTime.Now:yyyy-MM-dd HH:mm:ss} ===");

            var account = Locator.Current.GetRequiredService<LoginManager>().ActiveAccount;
            if (account == null)
            {
                Status = "Not logged in.";
                AppendLog(Status);
                return;
            }

            var http = Locator.Current.GetRequiredService<HttpClient>();
            var token = account.LoginInfo.Token.Token;
            var hash = RandomNumberGenerator.GetBytes(32);

            var joinUrl = ConfigConstants.AuthUrl + "api/session/join";
            using (var join = await joinUrl.SendAsync(http, url =>
                   {
                       var msg = new HttpRequestMessage(HttpMethod.Post, url)
                       {
                           Content = JsonContent.Create(new { hash = Convert.ToBase64String(hash), hwid = (string?)null }),
                       };
                       msg.Headers.Authorization = new AuthenticationHeaderValue("SS14Auth", token);
                       return msg;
                   }))
            {
                AppendLog($"[join] {(int)join.StatusCode} {join.StatusCode}");
                if (!join.IsSuccessStatusCode)
                {
                    AppendLog(await join.Content.ReadAsStringAsync());
                    Status = $"join failed: {(int)join.StatusCode}";
                    return;
                }
            }

            var hashParam = Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var hasJoinedUrl = ConfigConstants.AuthUrl + $"api/session/hasJoined?userId={account.UserId}&hash={hashParam}";
            using var hasJoined = await hasJoinedUrl.GetAsync(http);
            var body = await hasJoined.Content.ReadAsStringAsync();
            AppendLog($"[hasJoined] {(int)hasJoined.StatusCode} {hasJoined.StatusCode}");

            try
            {
                using var doc = JsonDocument.Parse(body);
                AppendLog(JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (JsonException)
            {
                AppendLog(body);
            }

            Status = $"hasJoined: {(int)hasJoined.StatusCode}";
        }
        catch (Exception e)
        {
            AppendLog($"Failed ({ErrorClassifier.Classify(e)}): {e}");
            Status = $"Failed: {e.Message}";
        }
        finally
        {
            Busy = false;
        }
    }

    public void ClearLog()
    {
        _log.Clear();
        Status = "";
        OnPropertyChanged(nameof(LogText));
    }

    private async Task RunBusy(Func<DeviceAttestationRunner, Task<AttestationRunResult>> action)
    {
        if (Busy || _manager == null)
            return;

        Busy = true;
        try
        {
            var result = await action(_manager.NewRun(AppendLog));
            Status = result.Code is { } code ? $"{result.Summary} ({code})" : result.Summary;
        }
        catch (Exception e)
        {
            AppendLog($"Unhandled: {e}");
        }
        finally
        {
            Busy = false;
        }
    }

    private void AppendLog(string line)
    {
        Log.Debug("Attestation: {Line}", line);
        Dispatcher.UIThread.Post(() =>
        {
            _log.AppendLine(line);
            OnPropertyChanged(nameof(LogText));
        });
    }
}
