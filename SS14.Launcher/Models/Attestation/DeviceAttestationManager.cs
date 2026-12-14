using System;
using System.ComponentModel;
using Avalonia.Threading;
using Microsoft.Toolkit.Mvvm.Messaging;
using Serilog;
using SS14.Launcher.Api;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Data;
using SS14.Launcher.Models.Logins;

namespace SS14.Launcher.Models.Attestation;

public enum AttestationConsent
{
    Unasked = 0,

    /// <summary>If the key goes missing later we ask again. We never throw a UAC prompt at them out of nowhere.</summary>
    Allowed = 1,

    /// <summary>Never asked again, and nothing runs.</summary>
    Declined = 2,
}

public enum AttestationState
{
    NotChecked,
    Checking,

    /// <summary>The user said no.</summary>
    Off,

    /// <summary>Not happening on this machine. <see cref="DeviceAttestationManager.UnsupportedReason"/> says why.</summary>
    Unsupported,

    /// <summary>No key yet, or the server forgot about it. Waiting on the user to say yes.</summary>
    NotEnrolled,

    Enrolling,
    Attested,
    Failed,
}

/// <summary>
/// Keeps the active account's session attested in the background.
/// Every token refresh is a brand new session on the server, so we redo it whenever the token changes.
/// </summary>
/// <remarks>
/// Background failures only get logged. If the user clicked something and it broke, they get the error popup.
/// </remarks>
public sealed class DeviceAttestationManager
{
    private readonly DataManager _cfg;
    private readonly LoginManager _loginMgr;
    private readonly AttestApi _api;

    private LoggedInAccount? _watched;
    private string? _checkedToken;
    private bool _needsEnrollment;
    private bool _promptHandledThisSession;
    private bool _busy;
    private bool _recheckPending;

    public DeviceAttestationManager(DataManager cfg, LoginManager loginMgr, AttestApi api)
    {
        _cfg = cfg;
        _loginMgr = loginMgr;
        _api = api;

        _loginMgr.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(LoginManager.ActiveAccount))
                Dispatcher.UIThread.Post(WatchActiveAccount);
        };
    }

    // Both of these fire on the UI thread.
    public event Action? PromptStateChanged;
    public event Action? StatusChanged;

    public AttestationConsent Consent
    {
        get => (AttestationConsent)_cfg.GetCVar(CVars.DeviceAttestationConsent);
        private set
        {
            _cfg.SetCVar(CVars.DeviceAttestationConsent, (int)value);
            _cfg.CommitConfig();
        }
    }

    public AttestationState State { get; private set; } = AttestationState.NotChecked;

    public string? LastSummary { get; private set; }
    public ErrorCode? LastCode { get; private set; }

    /// <summary>Only set while <see cref="State"/> is <see cref="AttestationState.Unsupported"/>.</summary>
    public AttestationUnsupportedReason? UnsupportedReason { get; private set; }

    public DateTimeOffset? LastRunAt { get; private set; }
    public DateTimeOffset? ExpiresAt { get; private set; }

    /// <summary>
    /// We need a key, they haven't said no, and we haven't already bugged them about it this launch.
    /// </summary>
    public bool ShouldPromptForEnrollment =>
        _needsEnrollment && !_promptHandledThisSession && Consent != AttestationConsent.Declined;

    public void Start()
    {
        WatchActiveAccount();
    }

    /// <summary>
    /// Attests the active session if it isn't already. The dev tab uses <paramref name="force"/> to do it anyway.
    /// </summary>
    public async void Check(bool force = false)
    {
        if (_busy)
        {
            _recheckPending = true;
            return;
        }

        if (Consent == AttestationConsent.Declined)
        {
            SetStatus(AttestationState.Off, "Declined by the user.");
            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            SetStatus(AttestationState.Unsupported, "Only supported on Windows.",
                reason: AttestationUnsupportedReason.NotWindows);
            return;
        }

        // Not going to change until the next launch, don't bother.
        if (!force && State == AttestationState.Unsupported)
            return;

        if (CurrentToken() is not { } token)
        {
            ExpiresAt = null;
            SetStatus(AttestationState.NotChecked, "No logged in account.");
            return;
        }

        if (!force && token == _checkedToken)
            return;

        _checkedToken = token;
        _busy = true;
        SetStatus(AttestationState.Checking, null);
        try
        {
            // Launcher got restarted but the session is still good, nothing to do.
            if (await TryGetStatus(token) is { } expires)
            {
                ApplyResult(new AttestationRunResult(AttestationOutcome.Attested, "Session already attested.",
                    ExpiresAt: expires));
                return;
            }

            ApplyResult(await NewRun(token).AttestAsync());
        }
        catch (Exception e)
        {
            Fail(e, "Device attestation check failed");
        }
        finally
        {
            FinishRun();
        }
    }

    /// <summary>
    /// The user said yes. Enrolls, which attests the session too.
    /// </summary>
    public async void Accept()
    {
        Consent = AttestationConsent.Allowed;
        _promptHandledThisSession = true;
        PromptStateChanged?.Invoke();

        if (_busy || CurrentToken() is not { } token)
            return;

        _checkedToken = token;
        _busy = true;
        SetStatus(AttestationState.Enrolling, "Waiting for the administrator prompt.");
        try
        {
            var result = await NewRun(token).EnrollAsync();
            ApplyResult(result);
            if (result.Outcome == AttestationOutcome.Declined)
            {
                // They hit no on UAC. Ask again next launch, not right now.
                SetStatus(AttestationState.NotEnrolled, result.Summary, result.Code);
            }
            else if (result.Outcome != AttestationOutcome.Enrolled && result.Code is { } code)
            {
                ShowError(code);
            }
        }
        catch (Exception e)
        {
            ShowError(Fail(e, "Device enrollment failed"));
        }
        finally
        {
            FinishRun();
        }
    }

    public void Decline()
    {
        Consent = AttestationConsent.Declined;
        _promptHandledThisSession = true;
        PromptStateChanged?.Invoke();
        SetStatus(AttestationState.Off, "Declined by the user.");
    }

    /// <summary>
    /// Dev tab only. Forgets what the user picked so the popup can show up again.
    /// </summary>
    public void ResetConsent()
    {
        Consent = AttestationConsent.Unasked;
        _promptHandledThisSession = false;
        if (State == AttestationState.Off)
            SetStatus(AttestationState.NotChecked, "Consent reset.");
        else
            StatusChanged?.Invoke();

        PromptStateChanged?.Invoke();
    }

    /// <summary>
    /// For the dev tab. If nobody is logged in it can only do the local stuff.
    /// </summary>
    public DeviceAttestationRunner NewRun(Action<string> log)
    {
        return new DeviceAttestationRunner(log, _api, CurrentToken());
    }

    private DeviceAttestationRunner NewRun(string token)
    {
        return new DeviceAttestationRunner(line => Log.Debug("Attestation: {Line}", line), _api, token);
    }

    private async System.Threading.Tasks.Task<DateTimeOffset?> TryGetStatus(string token)
    {
        try
        {
            return await _api.StatusAsync(token, default);
        }
        catch (AttestApiException e)
        {
            // The real run will complain about it properly.
            Log.Debug("Attestation status check failed ({Code}): {Message}", e.Code, e.Message);
            return null;
        }
    }

    private string? CurrentToken()
    {
        return _loginMgr.ActiveAccount is { Status: AccountLoginStatus.Available } account
            ? account.LoginInfo.Token.Token
            : null;
    }

    private void WatchActiveAccount()
    {
        if (_watched != null)
        {
            _watched.PropertyChanged -= OnAccountChanged;
            _watched.LoginInfo.PropertyChanged -= OnAccountChanged;
        }

        _watched = _loginMgr.ActiveAccount;
        if (_watched != null)
        {
            _watched.PropertyChanged += OnAccountChanged;
            _watched.LoginInfo.PropertyChanged += OnAccountChanged;
        }

        Check();
    }

    private void OnAccountChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(LoggedInAccount.Status) or nameof(LoginInfo.Token))
            Dispatcher.UIThread.Post(() => Check());
    }

    private void FinishRun()
    {
        _busy = false;
        if (!_recheckPending)
            return;

        _recheckPending = false;
        Check();
    }

    private void ApplyResult(AttestationRunResult result)
    {
        var state = result.Outcome switch
        {
            AttestationOutcome.Attested or AttestationOutcome.Enrolled => AttestationState.Attested,
            AttestationOutcome.NotEnrolled => AttestationState.NotEnrolled,
            AttestationOutcome.Unsupported => AttestationState.Unsupported,
            _ => AttestationState.Failed,
        };

        ExpiresAt = state == AttestationState.Attested ? result.ExpiresAt : null;
        if (result.Code is { } code)
            Log.Warning("Device attestation: {Outcome} ({Code}): {Summary}", result.Outcome, code, result.Summary);
        else if (result.Reason is { } reason)
            Log.Information("Device attestation unavailable ({Reason}): {Summary}", reason, result.Summary);

        if (state is AttestationState.NotEnrolled)
            SetNeedsEnrollment(true);
        else if (state is AttestationState.Attested or AttestationState.Unsupported)
            SetNeedsEnrollment(false);

        SetStatus(state, result.Summary, result.Code, result.Reason);
    }

    private ErrorCode Fail(Exception e, string message)
    {
        var code = ErrorClassifier.Classify(e, ErrorCodes.AttUnexpected);
        Log.Warning(e, "{Message} ({Code})", message, code);
        SetStatus(AttestationState.Failed, e.Message, code);
        return code;
    }

    private static void ShowError(ErrorCode code)
    {
        WeakReferenceMessenger.Default.Send(new ErrorOccurred(
            "error-overlay-title-attestation",
            "error-overlay-desc-attestation",
            code));
    }

    private void SetStatus(AttestationState state, string? summary, ErrorCode? code = null,
        AttestationUnsupportedReason? reason = null)
    {
        State = state;
        LastSummary = summary;
        LastCode = code;
        UnsupportedReason = state == AttestationState.Unsupported ? reason : null;
        if (state is not (AttestationState.Checking or AttestationState.Enrolling))
            LastRunAt = DateTimeOffset.Now;

        StatusChanged?.Invoke();
    }

    private void SetNeedsEnrollment(bool value)
    {
        if (_needsEnrollment == value)
            return;

        _needsEnrollment = value;
        PromptStateChanged?.Invoke();
    }
}
