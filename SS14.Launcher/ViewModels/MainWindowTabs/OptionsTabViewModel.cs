using System;
using System.Diagnostics;
using System.Threading.Tasks;
using Splat;
using SS14.Launcher.Localization;
using SS14.Launcher.Models.Attestation;
using SS14.Launcher.Models.ContentManagement;
using SS14.Launcher.Models.Data;
using SS14.Launcher.Models.EngineManager;
using SS14.Launcher.Utility;

namespace SS14.Launcher.ViewModels.MainWindowTabs;

public class OptionsTabViewModel : MainWindowTabViewModel
{
    public DataManager Cfg { get; }
    private readonly IEngineManager _engineManager;
    private readonly ContentManager _contentManager;

    public LanguageSelectorViewModel Language { get; } = new();

    private readonly DeviceAttestationManager _attestation;

    public OptionsTabViewModel()
    {
        Cfg = Locator.Current.GetRequiredService<DataManager>();
        _engineManager = Locator.Current.GetRequiredService<IEngineManager>();
        _contentManager = Locator.Current.GetRequiredService<ContentManager>();
        _attestation = Locator.Current.GetRequiredService<DeviceAttestationManager>();

        // Both stick around until the window closes, so never unsubscribed.
        _attestation.StatusChanged += () =>
        {
            OnPropertyChanged(nameof(AttestationStatus));
            OnPropertyChanged(nameof(CanSetUpAttestation));
        };

        DisableIncompatibleMacOS = OperatingSystem.IsMacOS();
    }

    public bool AttestationAvailable => TpmPlatform.IsSupported;

    // Only Windows needs admin for it.
    public string AttestationDescription => LocalizationManager.Instance.GetString(OperatingSystem.IsWindows()
        ? "tab-options-attestation-desc"
        : "tab-options-attestation-desc-no-admin");

    public string AttestationStatus
    {
        get
        {
            var loc = LocalizationManager.Instance;
            return _attestation.State switch
            {
                AttestationState.Checking or AttestationState.Enrolling => loc.GetString("tab-options-attestation-checking"),
                AttestationState.Off => loc.GetString("tab-options-attestation-off"),
                AttestationState.Unsupported => _attestation.UnsupportedReason switch
                {
                    AttestationUnsupportedReason.NoTpm => loc.GetString("tab-options-attestation-unsupported-no-tpm"),
                    AttestationUnsupportedReason.NoTpmAccess =>
                        loc.GetString("tab-options-attestation-unsupported-no-access"),
                    AttestationUnsupportedReason.TpmLocked =>
                        loc.GetString("tab-options-attestation-unsupported-tpm-locked"),
                    AttestationUnsupportedReason.NoEkCertificate or AttestationUnsupportedReason.EkUntrusted =>
                        loc.GetString("tab-options-attestation-unsupported-tpm-unrecognized"),
                    AttestationUnsupportedReason.ServerDisabled =>
                        loc.GetString("tab-options-attestation-unsupported-server"),
                    _ => loc.GetString("tab-options-attestation-unsupported"),
                },
                AttestationState.NotEnrolled => loc.GetString("tab-options-attestation-not-enrolled"),
                AttestationState.Attested => loc.GetString("tab-options-attestation-attested"),
                AttestationState.Failed => loc.GetString("tab-options-attestation-failed",
                    ("code", _attestation.LastCode?.ToString() ?? "?")),
                _ => loc.GetString("tab-options-attestation-not-checked"),
            };
        }
    }

    public bool CanSetUpAttestation => _attestation.State is AttestationState.Off or AttestationState.NotEnrolled
        or AttestationState.Failed;

    /// <summary>Also how you turn it back on after saying no.</summary>
    public void SetUpAttestation()
    {
        _attestation.Accept();
    }

    public void OpenAttestationSettings()
    {
        Helpers.OpenUri(ConfigConstants.AccountDeviceAttestationUrl);
    }
    public bool DisableIncompatibleMacOS { get; }

    public override string Name => LocalizationManager.Instance.GetString("tab-options-title");

    public bool CompatMode
    {
        get => Cfg.GetCVar(CVars.CompatMode);
        set
        {
            Cfg.SetCVar(CVars.CompatMode, value);
            Cfg.CommitConfig();
        }
    }

    public bool LogLauncherVerbose
    {
        get => Cfg.GetCVar(CVars.LogLauncherVerbose);
        set
        {
            Cfg.SetCVar(CVars.LogLauncherVerbose, value);
            Cfg.CommitConfig();
        }
    }

    public bool PrefetchFavoriteServers
    {
        get => Cfg.GetCVar(CVars.PrefetchFavoriteServers);
        set
        {
            Cfg.SetCVar(CVars.PrefetchFavoriteServers, value);
            Cfg.CommitConfig();
            OnPropertyChanged();
        }
    }

    public bool OverrideAssets
    {
        get => Cfg.GetCVar(CVars.OverrideAssets);
        set
        {
            Cfg.SetCVar(CVars.OverrideAssets, value);
            Cfg.CommitConfig();
        }
    }

    public void ClearEngines()
    {
        _engineManager.ClearAllEngines();
    }

    public async Task<bool> ClearServerContent()
    {
        return await _contentManager.ClearAll();
    }

    public void OpenLogDirectory()
    {
        Helpers.OpenFolder(LauncherPaths.DirLogs);
    }

    public void OpenAccountSettings()
    {
        Helpers.OpenUri(ConfigConstants.AccountManagementUrl);
    }
}
